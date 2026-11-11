(ns grants.core-test
  "Tests against the real grants daemon, built from ../daemon and run with
  its state in a temporary directory."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.pprint :as pprint]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [grants.core :as grants])
  (:import (clojure.lang ExceptionInfo)
           (java.io BufferedReader File InputStreamReader)
           (java.net StandardProtocolFamily URI UnixDomainSocketAddress)
           (java.net.http HttpClient HttpClient$Version HttpRequest HttpResponse$BodyHandlers)
           (java.nio.channels ServerSocketChannel)
           (java.nio.file Files)
           (java.nio.file.attribute FileAttribute)
           (java.util.concurrent CountDownLatch TimeUnit)))

;;; The daemon

(def ^:private made (atom []))

(defn- temp-dir
  "A fresh directory under java.io.tmpdir, removed when the tests end. The
  name is short because a Unix socket's path is limited to about 100 bytes."
  ^File [prefix]
  (let [dir (.toFile (Files/createTempDirectory prefix (make-array FileAttribute 0)))]
    (swap! made conj dir)
    dir))

(defn- remove-temp-dirs! []
  (doseq [dir @made
          f (reverse (file-seq dir))]
    (.delete ^File f))
  (reset! made []))

(def ^:private binary (atom nil))

(defn- build!
  "Builds the development daemon. Another change to the daemon may be half
  written while these tests run, so a failed build is tried again."
  []
  (let [out (File. (temp-dir "gb") "grants")]
    (loop [attempt 1]
      (let [p (-> (ProcessBuilder. ["go" "build" "-o" (str out) "./cmd/grants"])
                  (.directory (io/file ".." "daemon"))
                  (.redirectErrorStream true)
                  (.start))
            log (slurp (.getInputStream p))]
        (cond
          (zero? (.waitFor p)) (reset! binary (str out))
          (< attempt 4) (do (println "go build failed, trying again in 30 seconds:\n" log)
                            (Thread/sleep 30000)
                            (recur (inc attempt)))
          :else (throw (ex-info (str "go build failed:\n" log) {})))))))

(defn- start-daemon
  "Starts `grants daemon --standalone` with its state in dir and waits for
  the line that says where the gateway is."
  [^File dir port]
  (let [p (-> (ProcessBuilder. [@binary "daemon" "--standalone" "--port" (str port)])
              (doto (-> .environment (.put "GRANTS_DIR" (str dir))))
              (.redirectError (java.lang.ProcessBuilder$Redirect/appendTo (File. dir "daemon.err")))
              (.start))
        line (promise)]
    (doto (Thread. #(deliver line (.readLine (BufferedReader. (InputStreamReader. (.getInputStream p))))))
      (.setDaemon true)
      (.start))
    (let [l (deref line 10000 nil)]
      (if-let [[_ gateway port] (some->> l (re-matches #"gateway (http://127\.0\.0\.1:(\d+))"))]
        {:process p :dir dir :gateway gateway :port (parse-long port)}
        (do (.destroy p)
            (.waitFor p 10 TimeUnit/SECONDS)
            (throw (ex-info (str "the daemon didn't start: " (pr-str l) " "
                                 (slurp (File. dir "daemon.err")))
                            {})))))))

(defn- stop-daemon [{:keys [^Process process]}]
  (.destroy process)
  (.waitFor process 10 TimeUnit/SECONDS))

(def ^:private daemon (atom nil))

(defn- control
  "Sends one request to the daemon in dir and returns its ok."
  [dir op fields]
  (let [conn (#'grants/connect (File. (str dir) "control.sock"))]
    (try
      (#'grants/call conn "hello" {:protocol 1 :client "grants-clj tests"})
      (#'grants/call conn op fields)
      (finally (#'grants/close conn)))))

(defn- tasks-in
  "The daemon's running tasks for one project directory."
  [daemon-dir project]
  (filter #(= (str project) (get % "dir"))
          (get (control daemon-dir "status" {}) "tasks")))

;;; Settings and projects

(defn- set-props! [m]
  (doseq [[k v] m]
    (if v (System/setProperty k v) (System/clearProperty k))))

(defmacro ^:private with-props
  "Runs body with these system properties set, and puts them back after."
  [m & body]
  `(let [m# ~m
         old# (into {} (for [k# (keys m#)] [k# (System/getProperty k#)]))]
     (set-props! m#)
     (try ~@body (finally (set-props! old#)))))

(def ^:private file
  "{:app \"demo\"
    :grants {:llm/claude    {:provider :anthropic}
             :llm/other     {:provider :anthropic}
             :llm/third     {:provider :anthropic}
             :plaid/sandbox {:provider :http
                             :host     \"sandbox.plaid.com\"
                             :bound    :test
                             :attach   {\"PLAID-SECRET\" :secret}
                             :allow    [[:post \"/link/token/create\"]]}
             :database-url  {:provider :value
                             :bound    :test}}
    :tasks {:dev  {:grants [:llm/claude :llm/other :plaid/sandbox :database-url]}
            :solo {:grants [:llm/other]}}
    :default-task :dev}")

(defn- project
  "A project directory holding the test grants.edn, with :llm/claude
  registered at the daemon in daemon-dir."
  ^File [daemon-dir]
  (let [dir (temp-dir "gp")]
    (spit (File. dir "grants.edn") file)
    (control daemon-dir "register"
             {:dir (str dir)
              :grant "llm/claude"
              :anthropic {:federation_rule_id "fdrl_test" :organization_id "org_test"
                          :service_account_id "svac_test" :workspace_id "wrkspc_test"}})
    dir))

(defmacro ^:private in-project
  "Runs body with the library pointed at the daemon in daemon-dir and at a
  fresh project. `dir` names the project directory."
  [[dir daemon-dir] & body]
  `(let [d# ~daemon-dir
         ~dir (project d#)]
     (with-props {"grants.dir" (str d#) "user.dir" (str ~dir)}
       ~@body)))

(defn- failure
  "The ex-info that calling f throws."
  [f]
  (try (f) nil (catch ExceptionInfo e e)))

(defn- state []
  (some-> (find-ns 'grants.core.state) (ns-resolve 'state) deref))

(defn- task-url []
  (:url @(state)))

(defn- get-status
  "The status code of a GET of url."
  [url]
  (-> (HttpClient/newBuilder) (.version HttpClient$Version/HTTP_1_1) (.build)
      (.send (.build (HttpRequest/newBuilder (URI. url))) (HttpResponse$BodyHandlers/discarding))
      (.statusCode)))

(defn- eventually
  "Calls f every 100ms until it returns true or ms have passed."
  [ms f]
  (let [until (+ (System/currentTimeMillis) ms)]
    (loop []
      (cond (f) true
            (> (System/currentTimeMillis) until) false
            :else (do (Thread/sleep 100) (recur))))))

(use-fixtures :once
  (fn [run]
    (when (or (System/getenv "GRANTS_TASK_URL") (System/getenv "GRANTS_TASK"))
      (throw (ex-info "unset GRANTS_TASK_URL and GRANTS_TASK to run these tests" {})))
    (build!)
    (reset! daemon (start-daemon (temp-dir "gd") 0))
    (try (run)
         (finally (stop-daemon @daemon)
                  (remove-temp-dirs!)))))

(use-fixtures :each
  (fn [run]
    ;; A test that forgets to set grants.dir finds an empty directory and
    ;; never the real issuer's.
    (with-props {"grants.dir" (str (temp-dir "ge")) "grants.task" nil}
      (try (run) (finally (grants/reset-for-tests!))))))

;;; Tests

(deftest ready-grant
  (in-project [dir (:dir @daemon)]
    (let [v @(grants/grant :llm/claude)]
      (is (= {:base-url (str (task-url) "/llm.claude")
              :headers {"x-api-key" "grants-placeholder"}
              :host "api.anthropic.com"}
             v))
      (is (re-matches #"http://127\.0\.0\.1:\d+/t/gt1[a-z2-7]{52}" (task-url)))
      (is (str/starts-with? (task-url) (:gateway @daemon)))
      (is (= 200 (get-status (task-url))) "the task's URL works at the gateway")
      (is (= ["dev"] (map #(get % "task") (tasks-in (:dir @daemon) dir)))
          "the file's :default-task"))))

(deftest a-value-with-a-bound
  ;; No grant with a :bound can be ready in this build, so this checks the
  ;; mapping from the gateway's answer alone.
  (is (= {:base-url "http://127.0.0.1:1/t/x/plaid.sandbox"
          :headers {"PLAID-SECRET" "grants-placeholder"}
          :host "sandbox.plaid.com"
          :bound :test}
         (#'grants/value "http://127.0.0.1:1/t/x"
                         {"name" "plaid/sandbox" "segment" "plaid.sandbox" "kind" "http"
                          "host" "sandbox.plaid.com" "bound" "test"
                          "headers" {"PLAID-SECRET" "grants-placeholder"} "ready" true}))))

(deftest grant-not-registered
  (in-project [_ (:dir @daemon)]
    (let [e (failure #(deref (grants/grant :llm/other)))]
      (is (= {:grants/code "not_registered" :grants/grant :llm/other} (ex-data e)))
      (is (str/starts-with? (ex-message e) "Can't use grant :llm/other: "))
      (is (str/includes? (ex-message e) "grants init")))
    (testing "the other grants still work"
      (is (map? @(grants/grant :llm/claude))))))

(deftest grant-set-up-while-the-process-runs
  (in-project [dir (:dir @daemon)]
    ;; An application of its own, so that setting it up here doesn't set
    ;; :llm/other up for the other tests, which share the daemon.
    (spit (File. dir "grants.edn") (str/replace file "\"demo\"" "\"set-up-late\""))
    (is (= "not_registered" (:grants/code (ex-data (failure #(deref (grants/grant :llm/other)))))))
    ;; The owner runs grants init in a terminal.
    (control (:dir @daemon) "register"
             {:dir (str dir)
              :grant "llm/other"
              :anthropic {:federation_rule_id "fdrl_test" :organization_id "org_test"
                          :service_account_id "svac_test" :workspace_id "wrkspc_test"}})
    (is (= (str (task-url) "/llm.other") (:base-url @(grants/grant :llm/other)))
        "the next deref works with no restart")
    (is (= 1 (count (tasks-in (:dir @daemon) dir))))))

(deftest a-jdk-client-with-its-own-settings
  ;; Left alone, java.net.http.HttpClient offers an upgrade to HTTP/2 on
  ;; every plain http request. The gateway ignores the offer and answers in
  ;; HTTP/1.1, so an application's own client needs no setting.
  (in-project [_ (:dir @daemon)]
    @(grants/grant :llm/claude)
    (let [response (.send (HttpClient/newHttpClient)
                          (.build (HttpRequest/newBuilder (URI. (task-url))))
                          (HttpResponse$BodyHandlers/ofString))]
      (is (= 200 (.statusCode response)))
      (is (= HttpClient$Version/HTTP_1_1 (.version response)))
      (is (str/includes? (.body response) "\"llm/claude\"")))))

(deftest references-are-values
  (is (= (grants/grant :llm/claude) (grants/grant :llm/claude)))
  (is (= (hash (grants/grant :llm/claude)) (hash (grants/grant :llm/claude))))
  (is (not= (grants/grant :llm/claude) (grants/grant :llm/other)))
  (is (= (grants/fake {:base-url "x" :headers {}}) (grants/fake {:base-url "x" :headers {}})))
  (is (not= (grants/grant :llm/claude) (grants/fake {:base-url "x" :headers {}})))
  (is (= {:client (grants/grant :llm/claude)}
         (edn/read-string {:readers grants/readers} "{:client #grant :llm/claude}"))))

(deftest grant-with-nothing-sealed
  (in-project [_ (:dir @daemon)]
    (let [e (failure #(deref (grants/grant :plaid/sandbox)))]
      (is (= "not_sealed" (:grants/code (ex-data e))))
      (is (re-find #"grants seal :plaid/sandbox" (ex-message e))
          "the message says what to run"))))

(defn- own-app!
  "Gives the project an application name of its own. The daemon keeps sealed
  values by application, so tests that share it would otherwise see each
  other's values."
  [dir app]
  (spit (File. dir "grants.edn") (str/replace file "\"demo\"" (str "\"" app "\""))))

(defn- seal!
  "Puts a value on the machine for :database-url, as `grants seal` does."
  [dir secret]
  (control (:dir @daemon) "seal"
           {:dir (str dir) :grant "database-url" :values {"value" secret}}))

(deftest value-grant-before-sealing
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-before-sealing")
    (let [e (failure #(deref (grants/grant :database-url)))]
      (is (= {:grants/code "not_sealed" :grants/grant :database-url} (ex-data e)))
      (is (str/starts-with? (ex-message e) "Can't use grant :database-url: "))
      (is (str/includes? (ex-message e) "grants seal :database-url")))))

(deftest value-grant-sealed-while-the-process-runs
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-sealed-while-the-process-runs")
    (is (= "not_sealed" (:grants/code (ex-data (failure #(deref (grants/grant :database-url)))))))
    (seal! dir "postgres://app:pw@localhost/app_test")
    (is (= {:value "postgres://app:pw@localhost/app_test" :bound :test}
           @(grants/grant :database-url))
        "the next deref works with no restart")
    (is (= 1 (count (tasks-in (:dir @daemon) dir))))))

(deftest value-grant-comes-back-exactly
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-comes-back-exactly")
    (let [secret "-----BEGIN KEY-----\nab\"cd\\ef'\n  naïve ✓ 日本語 🔑\r\n\ttrailing  \n"]
      (seal! dir secret)
      (is (= secret (:value @(grants/grant :database-url)))))))

(deftest value-grant-sealed-again
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-sealed-again")
    (seal! dir "first")
    (is (= "first" (:value @(grants/grant :database-url))))
    (seal! dir "second")
    (is (= {:value "second" :bound :test} @(grants/grant :database-url))
        "nothing was kept from the deref before")))

(deftest value-grant-not-in-task
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-not-in-task")
    (seal! dir "hidden")
    (with-props {"grants.task" "solo"}
      (let [e (failure #(deref (grants/grant :database-url)))]
        (is (= {:grants/code "grant_not_in_task" :grants/grant :database-url} (ex-data e)))
        (is (str/includes? (ex-message e) ":solo"))))))

(deftest value-grant-failures-hold-no-secrets
  (in-project [dir (:dir @daemon)]
    (own-app! dir "value-grant-failures-hold-no-secrets")
    (let [secret "s3cret-value-1234"
          before (failure #(deref (grants/grant :database-url)))
          token (re-find #"gt1[a-z2-7]{52}" (task-url))]
      (seal! dir secret)
      (is (= secret (:value @(grants/grant :database-url))))
      ;; A wrong token is refused, and nothing listens at port 1.
      (let [refused (failure #(#'grants/fetch-value (str (task-url) "x") "database-url"))
            missing (failure #(#'grants/fetch-value "http://127.0.0.1:1/t/x" "database-url"))]
        (is (= "task_token_invalid" (:grants/code (ex-data refused))))
        (is (= "no_daemon" (:grants/code (ex-data missing))))
        (doseq [e [before refused missing]]
          (is (not (str/includes? (ex-message e) token)))
          (is (not (str/includes? (ex-message e) secret)))))
      (with-props {"grants.task" "solo"}
        (grants/reset-for-tests!)
        (let [e (failure #(deref (grants/grant :database-url)))
              solo-token (re-find #"gt1[a-z2-7]{52}" (task-url))]
          (is (= "grant_not_in_task" (:grants/code (ex-data e))))
          (is (not (str/includes? (ex-message e) solo-token)))
          (is (not (str/includes? (ex-message e) secret))))))))

(deftest value-grant-prints-without-deref
  (let [r (grants/grant :database-url)]
    (is (= "#grant :database-url" (pr-str r)))
    (is (= "{:db #grant :database-url}\n" (with-out-str (pprint/pprint {:db r}))))
    (is (nil? (state)) "nothing became a task")))

(deftest fake-value-grant
  (let [r (grants/fake {:value "x"})]
    (is (= {:value "x"} @r))
    (is (= "#grant/fake {:value \"x\"}" (pr-str r)))
    (is (nil? (state)))))

(deftest grant-not-in-task
  (in-project [_ (:dir @daemon)]
    (doseq [g [:llm/third :nope/none]]
      (testing g
        (let [e (failure #(deref (grants/grant g)))]
          (is (= {:grants/code "grant_not_in_task" :grants/grant g} (ex-data e)))
          (is (str/starts-with? (ex-message e) (str "Can't use grant " g ": ")))
          (is (str/includes? (ex-message e) ":dev")))))))

(deftest no-daemon
  (let [dir (temp-dir "gp")]
    (spit (File. dir "grants.edn") file)
    (with-props {"user.dir" (str dir)}
      (let [start (System/nanoTime)
            e (failure #(deref (grants/grant :llm/claude)))
            ms (/ (- (System/nanoTime) start) 1e6)]
        (is (< ms 4000))
        (is (= {:grants/code "no_daemon" :grants/grant :llm/claude} (ex-data e)))
        (is (str/starts-with? (ex-message e) "Can't use grant :llm/claude: "))
        (is (str/includes? (ex-message e) "GRANTS_TASK_URL"))
        (is (str/includes? (ex-message e) "grants init"))))))

(deftest daemon-that-never-answers
  (let [d (temp-dir "gh")
        dir (temp-dir "gp")
        server (doto (ServerSocketChannel/open StandardProtocolFamily/UNIX)
                 (.bind (UnixDomainSocketAddress/of (.toPath (File. d "control.sock")))))]
    (spit (File. dir "grants.edn") file)
    (try
      (with-props {"grants.dir" (str d) "user.dir" (str dir)}
        (let [start (System/nanoTime)
              e (failure #(deref (grants/grant :llm/claude)))
              ms (/ (- (System/nanoTime) start) 1e6)]
          (is (< 4900 ms 7000) "gives up on hello after five seconds")
          (is (= "no_daemon" (:grants/code (ex-data e))))
          (is (str/includes? (ex-message e) "didn't answer hello"))))
      (finally (.close server)))))

(deftest no-grants-file
  (with-props {"grants.dir" (str (:dir @daemon)) "user.dir" (str (temp-dir "gn"))}
    (let [e (failure #(deref (grants/grant :llm/claude)))]
      (is (= {:grants/code "no_file" :grants/grant :llm/claude} (ex-data e)))
      (is (str/includes? (ex-message e) "no grants.edn"))
      (is (str/includes? (ex-message e) "grants init")))))

(deftest file-found-above-the-working-directory
  (in-project [dir (:dir @daemon)]
    (let [below (doto (File. dir "a/b") .mkdirs)]
      (with-props {"user.dir" (str below)}
        (is (map? @(grants/grant :llm/claude)))
        (is (= 1 (count (tasks-in (:dir @daemon) dir))))))))

(deftest task-named-by-property
  (in-project [dir (:dir @daemon)]
    (with-props {"grants.task" "solo"}
      (is (= "not_registered" (:grants/code (ex-data (failure #(deref (grants/grant :llm/other)))))))
      (let [e (failure #(deref (grants/grant :llm/claude)))]
        (is (= "grant_not_in_task" (:grants/code (ex-data e))))
        (is (str/includes? (ex-message e) ":solo")))
      (is (= ["solo"] (map #(get % "task") (tasks-in (:dir @daemon) dir)))))))

(deftest unknown-task
  (in-project [_ (:dir @daemon)]
    (with-props {"grants.task" "nope"}
      (let [e (failure #(deref (grants/grant :llm/claude)))]
        (is (= {:grants/code "no_task" :grants/grant :llm/claude} (ex-data e)))
        (is (str/includes? (ex-message e) ":nope"))))))

(deftest printing-never-derefs
  ;; grants.dir is an empty directory here, so a deref would throw.
  (let [r (grants/grant :llm/claude)]
    (is (= "#grant :llm/claude" (pr-str r)))
    (is (= "{:client #grant :llm/claude}\n" (with-out-str (pprint/pprint {:client r}))))
    (is (= "#grant :llm/claude" (str/trim (with-out-str (print r)))))
    (is (nil? (state)) "nothing became a task")))

(deftest fake-grant
  (let [v {:base-url "http://localhost:9999" :headers {}}
        r (grants/fake v)]
    (is (= v @r))
    (is (= "#grant/fake {:base-url \"http://localhost:9999\", :headers {}}" (pr-str r)))
    (is (nil? (state)) "a fake doesn't make the process a task")))

(deftest reading-a-config
  (let [text "{:extraction {:client #grant :llm/claude}
               :test-client #grant/fake {:base-url \"http://localhost:9999\" :headers {}}}"
        config (edn/read-string {:readers grants/readers} text)]
    (is (instance? clojure.lang.IDeref (get-in config [:extraction :client])))
    (is (= {:base-url "http://localhost:9999" :headers {}} @(:test-client config)))
    (is (= (pr-str (edn/read-string {:default tagged-literal} text))
           (pr-str config))
        "a config prints as it was written")
    (is (nil? (state)) "reading did no I/O")
    (is (thrown? ExceptionInfo (edn/read-string {:readers grants/readers} "#grant \"llm/claude\"")))))

(deftest issuer-there-or-not
  (let [count-tasks #(count (get (control (:dir @daemon) "status" {}) "tasks"))
        before (count-tasks)]
    (with-props {"grants.dir" (str (:dir @daemon))}
      (is (true? (grants/issuer?))))
    (is (= before (count-tasks)) "issuer? declares nothing")
    (is (nil? (state))))
  (let [start (System/nanoTime)]
    (is (false? (grants/issuer?)))
    (is (< (/ (- (System/nanoTime) start) 1e6) 2500))))

(deftest two-threads-make-one-task
  (in-project [dir (:dir @daemon)]
    (let [n 8
          go (CountDownLatch. 1)
          results (doall (for [_ (range n)]
                           (future (.await go) @(grants/grant :llm/claude))))]
      (.countDown go)
      (is (apply = (map deref results)))
      (is (= 1 (count (tasks-in (:dir @daemon) dir)))))))

(deftest reload-keeps-the-task
  (in-project [dir (:dir @daemon)]
    (let [before @(grants/grant :llm/claude)]
      (require 'grants.core :reload)
      (is (= before @((resolve 'grants.core/grant) :llm/claude)))
      ;; tools.namespace's refresh removes the namespace and loads it again.
      ;; :reload because remove-ns leaves the lib in *loaded-libs*.
      (remove-ns 'grants.core)
      (require 'grants.core :reload)
      (is (= before @((resolve 'grants.core/grant) :llm/claude)))
      (is (= 1 (count (tasks-in (:dir @daemon) dir))))
      (is (= 200 (get-status (task-url)))))))

(deftest daemon-restarts
  (let [first-run (start-daemon (temp-dir "gr") 0)
        d (:dir first-run)
        again (atom nil)]
    (try
      (in-project [dir d]
        (let [before @(grants/grant :llm/claude)
              url (task-url)]
          (stop-daemon first-run)
          (testing "while the daemon is away"
            (is (= before @(grants/grant :llm/claude)) "a deref gives the last value"))
          ;; Coming back declares :dev by name, not the file's default.
          (spit (File. dir "grants.edn") (str/replace file ":default-task :dev" ":default-task :solo"))
          (reset! again (start-daemon d (:port first-run)))
          (is (eventually 10000 #(= ["dev"] (map (fn [t] (get t "task")) (tasks-in d dir))))
              "the task came back")
          (is (= url (task-url)))
          (is (= 200 (get-status url)) "the same URL works again")
          (is (= before @(grants/grant :llm/claude)))))
      (finally
        (stop-daemon first-run)
        (some-> @again stop-daemon)))))

(deftest daemon-restarts-and-refuses
  (let [first-run (start-daemon (temp-dir "gr") 0)
        d (:dir first-run)
        again (atom nil)]
    (try
      (in-project [dir d]
        @(grants/grant :llm/claude)
        (stop-daemon first-run)
        (io/delete-file (File. dir "grants.edn"))
        (reset! again (start-daemon d (:port first-run)))
        (is (eventually 10000 #(failure (fn [] @(grants/grant :llm/claude)))))
        (let [e (failure #(deref (grants/grant :llm/claude)))]
          (is (= {:grants/code "no_file" :grants/grant :llm/claude} (ex-data e)))
          (is (str/includes? (ex-message e) "declaring it again was refused")))
        (spit (File. dir "grants.edn") file)
        (is (= "no_file" (:grants/code (ex-data (failure #(deref (grants/grant :llm/claude))))))
            "the refusal stays"))
      (finally
        (stop-daemon first-run)
        (some-> @again stop-daemon)))))

(deftest task-url-from-the-launcher
  ;; GRANTS_TASK_URL can't be set inside this JVM, so a second JVM runs
  ;; under `grants run`. Its grants.dir names a directory with no socket,
  ;; so it works only if it never opens the control socket.
  (let [dir (project (:dir @daemon))
        code (str "(require 'grants.core)"
                  "(prn [(System/getenv \"GRANTS_TASK_URL\")"
                  "      @(grants.core/grant :llm/claude)"
                  "      (grants.core/issuer?)])")
        p (-> (ProcessBuilder. [@binary "run" "--"
                                (str (System/getProperty "java.home") "/bin/java")
                                "-cp" (System/getProperty "java.class.path")
                                (str "-Dgrants.dir=" (temp-dir "ge"))
                                "clojure.main" "-e" code])
              (.directory dir)
              (doto (-> .environment (.put "GRANTS_DIR" (str (:dir @daemon)))))
              (.redirectErrorStream true)
              (.start))
        out (future (slurp (.getInputStream p)))]
    (try
      (is (.waitFor p 60 TimeUnit/SECONDS))
      (let [text @out
            [url v issuer] (edn/read-string (last (str/split-lines text)))]
        (is (zero? (.exitValue p)) text)
        (is (re-matches #"http://127\.0\.0\.1:\d+/t/gt1[a-z2-7]{52}" url))
        (is (= {:base-url (str url "/llm.claude")
                :headers {"x-api-key" "grants-placeholder"}
                :host "api.anthropic.com"}
               v))
        (is (true? issuer)))
      (finally
        (when (.isAlive p)
          (.destroy p)
          (.waitFor p 10 TimeUnit/SECONDS))))))

(deftest token-encoding
  (is (= (apply str (repeat 52 \a)) (#'grants/base32 (byte-array 32))))
  (is (= (str (apply str (repeat 51 \7)) "q") (#'grants/base32 (byte-array 32 (byte -1)))))
  (is (re-matches #"gt1[a-z2-7]{52}" (#'grants/new-token))))

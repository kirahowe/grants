(ns grants.core
  "References to grants, for an application's config.

  `#grant :llm/claude` in a config reads as a reference and does nothing
  else. The first deref of any reference makes this process a task of the
  local issuer. Each deref returns the grant's value, a map with the
  `:base-url` to send requests to and the `:headers` to merge into them. A
  `:value` grant returns the secret itself under `:value`, which the process
  then holds. `#grant/fake` stands in for a grant in tests.

  doc/protocol.md in the grants repository is the wire contract."
  (:require [clojure.data.json :as json]
            [clojure.pprint :as pprint])
  (:import (clojure.lang ExceptionInfo IDeref Namespace)
           (java.io BufferedReader File IOException InputStreamReader Writer)
           (java.net StandardProtocolFamily URI UnixDomainSocketAddress)
           (java.net.http HttpClient HttpClient$Builder HttpClient$Version
                          HttpRequest HttpResponse HttpResponse$BodyHandlers)
           (java.nio ByteBuffer)
           (java.nio.channels Channels SocketChannel)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption)
           (java.security SecureRandom)
           (java.time Duration)))

(def ^:private client-name "grants-clj 0.1.0")

;;; Failures. Everything below throws `problem`. A deref adds the grant's
;;; name to the message.

(defn- problem
  ([code message] (problem code message nil))
  ([code message cause]
   (ex-info message {:grants/code code} cause)))

;;; Settings

(defn- setting [property variable]
  (or (not-empty (System/getProperty property))
      (not-empty (System/getenv variable))))

(defn- socket-file ^File []
  (File. (or (setting "grants.dir" "GRANTS_DIR")
             (str (System/getProperty "user.home") "/Library/Application Support/grants"))
         "control.sock"))

(defn- project-dir
  "The nearest directory at or above `user.dir` with a grants.edn. A symbolic
  link counts as found, as it does for the daemon, which then refuses it."
  []
  (let [start (.getAbsoluteFile (File. (System/getProperty "user.dir")))]
    (loop [dir start]
      (cond
        (nil? dir)
        (throw (problem "no_file" (str "there's no grants.edn in " start
                                       " or any directory above it. Run: grants init")))

        (Files/exists (.toPath (File. dir "grants.edn"))
                      (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))
        (str dir)

        :else (recur (.getParentFile dir))))))

(defn- base32
  "32 bytes in lower-case RFC 4648 base32 with no padding: 52 characters."
  [^bytes raw]
  ;; 256 bits and 4 zero bits on the right make 52 groups of 5.
  (let [n (.shiftLeft (BigInteger. 1 raw) 4)]
    (apply str (for [i (range 51 -1 -1)]
                 (.charAt "abcdefghijklmnopqrstuvwxyz234567"
                          (bit-and (.intValue (.shiftRight n (int (* 5 i)))) 31))))))

(defn- new-token []
  (let [raw (byte-array 32)]
    (.nextBytes (SecureRandom.) raw)
    (str "gt1" (base32 raw))))

;;; The control socket. A connection is a map of the channel, a reader over
;;; it, and a counter for request ids.

(defn- within
  "Calls f, and closes ch if f takes longer than ms. Closing the channel makes
  a blocked connect or read throw, which is the only timeout a blocking
  SocketChannel has."
  [ms ^SocketChannel ch f]
  (let [timer (doto (Thread. (fn []
                               (try (Thread/sleep (long ms))
                                    (.close ch)
                                    (catch InterruptedException _))))
                (.setDaemon true)
                (.start))]
    (try (f) (finally (.interrupt timer)))))

(defn- unreachable [^File socket cause]
  (problem "no_daemon"
           (str "GRANTS_TASK_URL isn't set, and nothing answered on the issuer's control socket at "
                socket ". Run: grants init")
           cause))

(defn- connect [^File socket]
  (let [ch (SocketChannel/open StandardProtocolFamily/UNIX)]
    (try
      (within 2000 ch #(.connect ch (UnixDomainSocketAddress/of (.toPath socket))))
      {:channel ch
       :in (BufferedReader. (InputStreamReader. (Channels/newInputStream ch) StandardCharsets/UTF_8))
       :ids (atom -1)}
      (catch IOException e
        (.close ch)
        (throw (unreachable socket e))))))

(defn- close [conn]
  (some-> ^SocketChannel (:channel conn) .close))

(defn- call
  "Sends one request and returns the `ok` of its reply, skipping events. An
  error reply throws with the daemon's code and message."
  [{:keys [^SocketChannel channel ^BufferedReader in ids]} op fields]
  (let [id (swap! ids inc)
        line (str (json/write-str (assoc fields :id id :op op)) "\n")
        reply (within 5000 channel
                      (fn []
                        (try
                          (.write channel (ByteBuffer/wrap (.getBytes line StandardCharsets/UTF_8)))
                          (loop []
                            (let [raw (.readLine in)
                                  m (some-> raw json/read-str)]
                              (cond
                                (nil? raw) (throw (IOException. "closed"))
                                (contains? m "event") (recur)
                                :else m)))
                          (catch IOException e
                            (throw (problem "no_daemon"
                                            (if (.isOpen channel)
                                              (str "the daemon closed the connection during " op)
                                              (str "the daemon didn't answer " op " within 5 seconds"))
                                            e))))))]
    (if-let [{:strs [code message]} (get reply "error")]
      (throw (problem code message))
      (get reply "ok"))))

(defn- declare-task
  "Opens a connection and declares a task on it. Returns the connection with
  the task's URL and name."
  [dir task token]
  (let [conn (connect (socket-file))]
    (try
      (call conn "hello" {:protocol 1 :client client-name})
      (let [ok (call conn "declare" (cond-> {:dir dir :token token} task (assoc :task task)))]
        (assoc conn :url (get ok "url") :task (get ok "task")))
      (catch Throwable e
        (close conn)
        (throw e)))))

;;; The gateway

(def ^:private http
  ;; HTTP/1.1 because that is all the gateway speaks, so offering it HTTP/2
  ;; on every request would be wasted. No proxy, whatever the JVM is set to
  ;; use, because the task's URL holds its token and goes nowhere but the
  ;; gateway.
  (delay (-> (HttpClient/newBuilder)
             (.version HttpClient$Version/HTTP_1_1)
             (.proxy HttpClient$Builder/NO_PROXY)
             (.connectTimeout (Duration/ofSeconds 2))
             (.build))))

(defn- gateway-get
  "GET of a URL at the gateway. Returns the status, the parsed JSON body and
  a phrase that names the gateway. Messages leave out the URL, because the
  token in it is the task's key."
  [url]
  (let [uri (URI. url)
        gateway (str "the gateway at " (.getHost uri) ":" (.getPort uri))
        ^HttpResponse response
        (try
          (.send ^HttpClient @http
                 (-> (HttpRequest/newBuilder uri) (.timeout (Duration/ofSeconds 5)) (.build))
                 (HttpResponse$BodyHandlers/ofString))
          (catch IOException e
            (throw (problem "no_daemon" (str "nothing answered at " gateway ". Run: grants doctor") e))))
        body (try (json/read-str (.body response))
                  (catch Exception e
                    (throw (problem "no_daemon" (str "what answered at " gateway " isn't the grants gateway. Run: grants doctor") e))))]
    {:status (.statusCode response) :body body :gateway gateway}))

(defn- describe
  "GET of the task's URL. Returns the task's name and its grants by name."
  [url]
  (let [{:keys [status body gateway]} (gateway-get url)]
    (if (= 200 status)
      {:task (get body "task")
       :grants (into {} (map (juxt #(get % "name") identity)) (get body "grants"))}
      (let [{:strs [code message]} (get body "error")]
        (throw (problem code (str gateway " refused the task's URL: " message)))))))

(defn- fetch-value
  "GET of a :value grant's secret. It is asked for at every deref and handed
  back without being kept anywhere."
  [url segment]
  (let [{:keys [status body gateway]} (gateway-get (str url "/" segment "/value"))]
    (cond
      (and (= 200 status) (string? (get body "value")))
      (get body "value")

      (= 200 status)
      (throw (problem "no_daemon" (str "what answered at " gateway " isn't the grants gateway. Run: grants doctor")))

      :else
      (let [{:strs [code message]} (get body "error")]
        (throw (if code
                 (problem code message)
                 (problem "no_daemon" (str "what answered at " gateway " isn't the grants gateway. Run: grants doctor"))))))))

;;; The process's task. Its state lives in a var in a namespace that is made
;;; here at run time and has no file. A reload of grants.core, or
;;; tools.namespace removing it, leaves that namespace alone, so the reloaded
;;; code finds the same connection and token. The state is an atom of plain
;;; data:
;;;
;;;   :url      the task's URL
;;;   :grants   the last answer from `describe`
;;;   :channel  :in :ids  the connection, when this process declared the task
;;;   :dir :task :token   what was declared, to declare it again
;;;   :error    a refusal that ended the task for good
;;;   :ended    set by `reset-for-tests!`

(defn- holder ^Namespace []
  (create-ns 'grants.core.state))

(defn- state []
  (let [ns (holder)]
    (locking ns
      @(or (.findInternedVar ns 'state)
           (intern ns 'state (atom {}))))))

(declare hold)

(defn- install!
  "Puts a fresh connection in the state, unless the state has ended."
  [st conn]
  (swap! st merge (select-keys conn [:channel :in :ids :url :task]))
  (when (:ended @st) (close conn)))

(defn- start! [st]
  (when-not (:url @st)
    (if-let [url (not-empty (System/getenv "GRANTS_TASK_URL"))]
      (swap! st assoc :url url)
      (let [dir (project-dir)
            token (new-token)
            conn (declare-task dir (setting "grants.task" "GRANTS_TASK") token)]
        (install! st conn)
        ;; The name from the reply, so that coming back declares this task
        ;; even if the file's :default-task has changed.
        (swap! st assoc :dir dir :task (:task conn) :token token)
        (doto (Thread. ^Runnable (fn [] (hold st)) "grants task")
          (.setDaemon true)
          (.start)))))
  (swap! st assoc :grants (describe (:url @st))))

(defn- come-back
  "Declares the same task with the same token until the daemon answers.
  Returns true when the task is back. A refusal other than token_in_use is
  recorded and ends the task for good."
  [st]
  (loop []
    (when-not (:ended @st)
      (let [{:keys [dir task token]} @st
            result (try (declare-task dir task token) (catch ExceptionInfo e e))
            code (:grants/code (ex-data result))]
        (cond
          (nil? code)
          (do (install! st result)
              (try (swap! st assoc :grants (describe (:url result)))
                   (catch ExceptionInfo _))
              true)

          (#{"no_daemon" "token_in_use"} code)
          (do (Thread/sleep 200) (recur))

          :else
          (do (swap! st assoc :error
                     {:code code
                      :message (str "the task ended when the daemon went away, and declaring it again was refused: "
                                    (ex-message result))})
              false))))))

(defn- hold
  "Runs on its own thread for as long as the process holds the task. The
  daemon sends nothing unasked, so a read returns only when the connection
  ends."
  [st]
  (loop []
    (let [{:keys [^BufferedReader in] :as conn} @st]
      (try (while (some? (.readLine in)))
           (catch IOException _))
      (close conn))
    (when (and (not (:ended @st)) (come-back st))
      (recur))))

(defn- task []
  (let [st (state)]
    (locking st
      (let [s @st]
        (if-let [{:keys [code message]} (:error s)]
          (throw (problem code message))
          (if (:grants s) s (start! st)))))))

(defn- value [url {:strs [segment kind host bound headers ready] :as g}]
  (cond
    (not (#{"http" "value"} kind))
    (throw (problem "unsupported" (str "it's a " kind " grant, and this library has no " kind " yet")))

    (not ready)
    (let [{:strs [code message]} (get g "problem")]
      (throw (problem code message)))

    (= "value" kind)
    (cond-> {:value (fetch-value url segment)}
      bound (assoc :bound (keyword bound)))

    :else
    (cond-> {:base-url (str url "/" segment) :headers headers}
      host (assoc :host host)
      bound (assoc :bound (keyword bound)))))

(defn- ask-again
  "Fetches the task's grants again. A grant that wasn't ready may be by now,
  because what makes it ready happens outside this process: the owner runs
  grants init or grants seal in a terminal."
  []
  (let [st (state)]
    (locking st
      (swap! st assoc :grants (describe (:url @st))))))

(defn- resolve-grant [grant]
  (try
    (let [name (subs (str grant) 1)
          s (task)
          {:keys [url grants]} (if (false? (get-in s [:grants :grants name "ready"]))
                                 (ask-again)
                                 s)]
      (if-let [g (get-in grants [:grants name])]
        (value url g)
        (throw (problem "grant_not_in_task"
                        (str "the task :" (:task grants) " doesn't list it. Add it to grants.edn"
                             " and to the task's :grants")))))
    (catch ExceptionInfo e
      (if-let [code (:grants/code (ex-data e))]
        (throw (ex-info (str "Can't use grant " grant ": " (ex-message e))
                        {:grants/code code :grants/grant grant}
                        (ex-cause e)))
        (throw e)))))

;;; References

;; Two references to the same grant are equal, so a config that is read
;; again compares equal to the one read before.
(deftype Reference [tag form]
  IDeref
  (deref [_]
    (if (= tag 'grant/fake) form (resolve-grant form)))
  Object
  (equals [_ other]
    (and (instance? Reference other)
         (= tag (.-tag ^Reference other))
         (= form (.-form ^Reference other))))
  (hashCode [_]
    (hash [tag form])))

(defmethod print-method Reference [^Reference r ^Writer w]
  (.write w (str "#" (.-tag r) " " (pr-str (.-form r)))))

;; pprint's own dispatch derefs anything that is IDeref.
(defmethod pprint/simple-dispatch Reference [r]
  (pr r))

(defn grant
  "A reference to the grant with this name, for `#grant :llm/claude`. It does
  no I/O. Deref it for each request and don't keep the value.

  A deref returns `{:base-url .. :headers .. :host ..}`, plus `:bound` when
  the grant has one. For a `:value` grant it returns `{:value \"..\"}` with
  `:bound` in the same way, and asks the gateway for the secret on every
  deref, so a value sealed again shows at the next one.

  The first deref of any reference makes this process a task. A deref that
  can't produce a value throws ex-info whose data has `:grants/code` and
  `:grants/grant`."
  [name]
  (when-not (keyword? name)
    (throw (ex-info (str "#grant takes a grant's name as a keyword, such as :llm/claude, not "
                         (pr-str name))
                    {:grants/code "bad_reference" :grants/grant name})))
  (->Reference 'grant name))

(defn fake
  "A reference whose deref is `value`, for `#grant/fake {:base-url ..
  :headers ..}` or `#grant/fake {:value \"..\"}` in a test config. It never
  opens a socket or a network connection."
  [value]
  (when-not (map? value)
    (throw (ex-info (str "#grant/fake takes a map, such as {:base-url \"http://localhost:9999\" :headers {}}, not "
                         (pr-str value))
                    {:grants/code "bad_reference"})))
  (->Reference 'grant/fake value))

(def readers
  "The reader functions for `clojure.edn/read-string`'s `:readers`."
  {'grant grant
   'grant/fake fake})

(defn issuer?
  "True when GRANTS_TASK_URL is set or the issuer's control socket accepts a
  connection within two seconds. It doesn't declare a task. A test that needs
  a real grant uses it to skip."
  []
  (boolean
   (or (not-empty (System/getenv "GRANTS_TASK_URL"))
       (try (close (connect (socket-file)))
            true
            (catch ExceptionInfo _ false)))))

(defn reset-for-tests!
  "Ends this process's task and forgets it, so the next deref declares a new
  one. It is for this library's own tests. An application shouldn't call
  it: anything that copied the task's URL stops working."
  []
  (let [ns (holder)]
    (when-let [st (locking ns
                    (when-let [v (.findInternedVar ns 'state)]
                      (ns-unmap ns 'state)
                      @v))]
      (swap! st assoc :ended true)
      (close @st))))

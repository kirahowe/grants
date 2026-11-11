// The daemon's Secure Enclave keys, exported to Go as C functions.
//
// A key is made in the enclave and never leaves it. What the daemon stores
// is CryptoKit's data representation: an encrypted blob that only this
// machine's enclave can turn back into a key. The enclave ties a key to the
// device and not to the program that made it, so any process that can read
// the blob can use the key. doc/design.md, "Two builds", says what follows
// from that.
//
// Nothing here touches the keychain or shows a prompt.

import CryptoKit
import Foundation
import Security

// Results. Zero is success.
private let noEnclave: Int32 = 1
private let noAccessControl: Int32 = 2
private let createFailed: Int32 = 3
private let bufferTooSmall: Int32 = 4
private let restoreFailed: Int32 = 5
private let signFailed: Int32 = 6

/// Makes a P-256 signing key and writes its stored form to `blob`.
///
/// The key is usable after the first unlock since boot. With "when
/// unlocked", nothing would work while the screen is locked, and a server's
/// scheduled work would stop.
@_cdecl("grants_enclave_create")
public func grantsEnclaveCreate(
    _ blob: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ length: UnsafeMutablePointer<Int>
) -> Int32 {
    guard SecureEnclave.isAvailable else { return noEnclave }
    var error: Unmanaged<CFError>?
    guard
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &error)
    else { return noAccessControl }
    guard let key = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
        return createFailed
    }
    let stored = key.dataRepresentation
    guard stored.count <= capacity else { return bufferTooSmall }
    stored.copyBytes(to: blob, count: stored.count)
    length.pointee = stored.count
    return 0
}

/// Writes the public key of a stored key to `point`: 65 bytes, 0x04 || X || Y.
@_cdecl("grants_enclave_public")
public func grantsEnclavePublic(
    _ blob: UnsafePointer<UInt8>, _ length: Int, _ point: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard
        let key = try? SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: Data(bytes: blob, count: length))
    else { return restoreFailed }
    let x963 = key.publicKey.x963Representation
    guard x963.count == 65 else { return restoreFailed }
    x963.copyBytes(to: point, count: 65)
    return 0
}

/// Signs `message` with a stored key and writes the signature to
/// `signature`: 64 bytes, r || s, which is the form a JWT carries. CryptoKit
/// hashes the message with SHA-256 itself.
@_cdecl("grants_enclave_sign")
public func grantsEnclaveSign(
    _ blob: UnsafePointer<UInt8>, _ length: Int,
    _ message: UnsafePointer<UInt8>, _ messageLength: Int,
    _ signature: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard
        let key = try? SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: Data(bytes: blob, count: length))
    else { return restoreFailed }
    guard let made = try? key.signature(for: Data(bytes: message, count: messageLength)) else {
        return signFailed
    }
    let raw = made.rawRepresentation
    guard raw.count == 64 else { return signFailed }
    raw.copyBytes(to: signature, count: 64)
    return 0
}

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
private let badPeer: Int32 = 7
private let agreeFailed: Int32 = 8

/// The rule every key here is made with. The key is usable after the first
/// unlock since boot. With "when unlocked", nothing would work while the
/// screen is locked, and a server's scheduled work would stop.
private func afterFirstUnlock() -> SecAccessControl? {
    var error: Unmanaged<CFError>?
    return SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], &error)
}

/// Copies a key's stored form to `blob`.
private func store(
    _ stored: Data, _ blob: UnsafeMutablePointer<UInt8>, _ capacity: Int,
    _ length: UnsafeMutablePointer<Int>
) -> Int32 {
    guard stored.count <= capacity else { return bufferTooSmall }
    stored.copyBytes(to: blob, count: stored.count)
    length.pointee = stored.count
    return 0
}

/// Makes a P-256 signing key and writes its stored form to `blob`.
@_cdecl("grants_enclave_create")
public func grantsEnclaveCreate(
    _ blob: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ length: UnsafeMutablePointer<Int>
) -> Int32 {
    guard SecureEnclave.isAvailable else { return noEnclave }
    guard let access = afterFirstUnlock() else { return noAccessControl }
    guard let key = try? SecureEnclave.P256.Signing.PrivateKey(accessControl: access) else {
        return createFailed
    }
    return store(key.dataRepresentation, blob, capacity, length)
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

/// Makes a P-256 key-agreement key and writes its stored form to `blob`.
/// Sealed values are encrypted to its public half.
@_cdecl("grants_enclave_sealing_create")
public func grantsEnclaveSealingCreate(
    _ blob: UnsafeMutablePointer<UInt8>, _ capacity: Int, _ length: UnsafeMutablePointer<Int>
) -> Int32 {
    guard SecureEnclave.isAvailable else { return noEnclave }
    guard let access = afterFirstUnlock() else { return noAccessControl }
    guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access) else {
        return createFailed
    }
    return store(key.dataRepresentation, blob, capacity, length)
}

/// Writes the public key of a stored sealing key to `point`: 65 bytes,
/// 0x04 || X || Y.
@_cdecl("grants_enclave_sealing_public")
public func grantsEnclaveSealingPublic(
    _ blob: UnsafePointer<UInt8>, _ length: Int, _ point: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard
        let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: blob, count: length))
    else { return restoreFailed }
    let x963 = key.publicKey.x963Representation
    guard x963.count == 65 else { return restoreFailed }
    x963.copyBytes(to: point, count: 65)
    return 0
}

/// Agrees on a secret between a stored sealing key and `peer`, a public key
/// as 65 bytes, and writes the secret to `secret`: the 32 bytes of the x
/// coordinate. The enclave does the arithmetic, so the private key never
/// reaches this process.
@_cdecl("grants_enclave_sealing_agree")
public func grantsEnclaveSealingAgree(
    _ blob: UnsafePointer<UInt8>, _ length: Int,
    _ peer: UnsafePointer<UInt8>, _ secret: UnsafeMutablePointer<UInt8>
) -> Int32 {
    guard
        let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: blob, count: length))
    else { return restoreFailed }
    guard
        let other = try? P256.KeyAgreement.PublicKey(
            x963Representation: Data(bytes: peer, count: 65))
    else { return badPeer }
    guard let shared = try? key.sharedSecretFromKeyAgreement(with: other) else {
        return agreeFailed
    }
    let raw = shared.withUnsafeBytes { Data($0) }
    guard raw.count == 32 else { return agreeFailed }
    raw.copyBytes(to: secret, count: 32)
    return 0
}

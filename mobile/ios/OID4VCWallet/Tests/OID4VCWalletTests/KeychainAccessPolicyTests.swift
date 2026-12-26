import Security
import XCTest
@testable import OID4VCWallet

/// What guards each key KeychainKeyStore makes: its access control's
/// flags, when it's accessible, and its access group.
final class KeychainAccessPolicyTests: XCTestCase {
    private typealias Options = KeychainKeyStore.Options

    func testEnclaveAccessControlReachesPrivateKeyAttributes() throws {
        let store = KeychainKeyStore(options: Options(holderAccessGroup: "TEAM.group"))
        for purpose in KeyPurpose.allCases {
            let attrs = try store.keyCreationAttributes(id: "test", purpose: purpose) as NSDictionary
            XCTAssertEqual(attrs[kSecAttrTokenID] as? String, kSecAttrTokenIDSecureEnclave as String)
            let privateAttrs = try XCTUnwrap(attrs[kSecPrivateKeyAttrs] as? NSDictionary)
            XCTAssertEqual(privateAttrs[kSecAttrIsPermanent] as? Bool, true)
            XCTAssertEqual(privateAttrs[kSecAttrAccessGroup] as? String, purpose == .holder ? "TEAM.group" : nil)
            XCTAssertNil(privateAttrs[kSecAttrAccessible])
            XCTAssertNil(attrs[kSecAttrAccessControl])
            let access = try XCTUnwrap(privateAttrs[kSecAttrAccessControl])
            XCTAssertEqual(CFGetTypeID(access as CFTypeRef), SecAccessControlGetTypeID())
            let holder = purpose == .holder
            let expected = try XCTUnwrap(SecAccessControlCreateWithFlags(
                nil, holder ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                holder ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage], nil))
            XCTAssertTrue(CFEqual(access as CFTypeRef, expected), "access control for \(purpose)")
        }
    }

    func testSoftwareKeyWithoutPresenceUsesDirectAccessibility() throws {
        let store = KeychainKeyStore(options: Options(secureEnclave: false, persistent: false, holderUserPresence: false))
        let attrs = try store.keyCreationAttributes(id: "test", purpose: .holder) as NSDictionary
        XCTAssertNil(attrs[kSecAttrTokenID])
        let privateAttrs = try XCTUnwrap(attrs[kSecPrivateKeyAttrs] as? NSDictionary)
        XCTAssertEqual(privateAttrs[kSecAttrIsPermanent] as? Bool, false)
        XCTAssertNil(privateAttrs[kSecAttrAccessControl])
        #if os(iOS)
        XCTAssertEqual(privateAttrs[kSecAttrAccessible] as? String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #else
        XCTAssertNil(privateAttrs[kSecAttrAccessible])
        #endif
    }

    func testDefaultHolderKeyNeedsPresenceAndAPasscode() {
        let policy = KeychainKeyStore.accessPolicy(purpose: .holder, options: Options())
        XCTAssertEqual(policy.flags, [.privateKeyUsage, .userPresence])
        XCTAssertEqual(policy.accessible, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)
        XCTAssertNil(policy.accessGroup)
    }

    func testDefaultSilentKeysNeedTheDeviceUnlocked() {
        for purpose in [KeyPurpose.instance, .dpop] {
            let policy = KeychainKeyStore.accessPolicy(purpose: purpose, options: Options(holderAccessGroup: "TEAM.group"))
            XCTAssertEqual(policy.flags, [.privateKeyUsage], "\(purpose)")
            XCTAssertEqual(policy.accessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, "\(purpose)")
            // Only holder keys are shared with an extension.
            XCTAssertNil(policy.accessGroup, "\(purpose)")
        }
    }

    func testHolderKeyInTheSharedGroup() {
        let policy = KeychainKeyStore.accessPolicy(purpose: .holder, options: Options(holderAccessGroup: "TEAM.group"))
        XCTAssertEqual(policy.accessGroup, "TEAM.group")
    }

    func testSoftwareKeyWithoutPresenceHasNoAccessControl() {
        let policy = KeychainKeyStore.accessPolicy(
            purpose: .holder, options: Options(secureEnclave: false, holderUserPresence: false))
        XCTAssertEqual(policy.flags, [])
        // Set as the key's own accessibility on iOS instead.
        XCTAssertEqual(policy.accessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
    }

    func testEveryCombination() {
        for purpose in KeyPurpose.allCases {
            for secureEnclave in [false, true] {
                for presence in [false, true] {
                    for group in [nil, "TEAM.group"] as [String?] {
                        for persistent in [false, true] {
                            let options = Options(secureEnclave: secureEnclave, persistent: persistent,
                                                  holderUserPresence: presence, holderAccessGroup: group)
                            let policy = KeychainKeyStore.accessPolicy(purpose: purpose, options: options)
                            let name = "\(purpose) enclave=\(secureEnclave) presence=\(presence) group=\(group ?? "nil") persistent=\(persistent)"
                            let isHolder = purpose == .holder
                            XCTAssertEqual(policy.flags.contains(.privateKeyUsage), secureEnclave, name)
                            XCTAssertEqual(policy.flags.contains(.userPresence), isHolder && presence, name)
                            XCTAssertEqual(policy.flags.subtracting([.privateKeyUsage, .userPresence]), [], name)
                            XCTAssertEqual(policy.accessible,
                                           isHolder && presence
                                               ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
                                               : kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                           name)
                            XCTAssertEqual(policy.accessGroup, isHolder ? group : nil, name)
                        }
                    }
                }
            }
        }
    }
}

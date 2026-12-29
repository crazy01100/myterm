import Foundation

extension RDPPasswordVault {
    static var local: Self {
        let service = "tw.local.MySSHClient.rdp-password"
        let account = "bound-items-v1"
        return Self(load: { try LocalSecretVaultStore.data(service: service, account: account) },
                    persist: { try LocalSecretVaultStore.save($0, service: service, account: account) })
    }
}

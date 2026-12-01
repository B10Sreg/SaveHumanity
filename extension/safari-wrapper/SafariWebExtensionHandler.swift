import SafariServices
import os.log

class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let request = context.inputItems.first as? NSExtensionItem
        let profile: UUID? = request?.userInfo?[SFExtensionProfileKey] as? UUID
        let message: Any? = request?.userInfo?[SFExtensionMessageKey]

        os_log(.default, "Shield Anti-Dark-Patterns Safari native bridge received message (profile: %{public}@)", profile?.uuidString ?? "default")

        let response = NSExtensionItem()
        response.userInfo = [
            SFExtensionMessageKey: [
                "status": "ok",
                "engine": "shield-anti-dark-patterns-safari",
                "received": message != nil
            ]
        ]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}

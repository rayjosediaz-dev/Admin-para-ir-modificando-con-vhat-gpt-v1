import SwiftUI
import PhotosUI
import UIKit
import UniformTypeIdentifiers

extension UTType {
    static let pantherPatch = UTType(importedAs: "com.pantherkeygarden.patch3105", conformingTo: .data)
}
import Security

struct AdminKey: Decodable, Identifiable, Hashable {
    let id: String
    let code: String
    let app_id: String?
    let label: String
    let expires_at: String?
    let permanent: Bool
    let pending_activation: Bool?
    let pending_seconds: Int?
    let revoked: Bool
    let device_bound: Bool
    let active: Bool
    let revision: Int
    let device_name: String?
    let device_model: String?
    let ios_version: String?
    let owner_reseller_id: String?
    let batch_id: String?
}
// Los nombres personalizados se conservan en este dispositivo, sin modificar las keys.
private enum KeyOwnerNames {
    private static let storageKey = "panther.admin.keyOwnerNames.v1"
    static func name(for key: AdminKey) -> String {
        let saved = UserDefaults.standard.dictionary(forKey: storageKey) as? [String: String] ?? [:]
        return saved[key.code] ?? key.label
    }
    static func save(_ name: String, for key: AdminKey) {
        var saved = UserDefaults.standard.dictionary(forKey: storageKey) as? [String: String] ?? [:]
        let cleaned = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.isEmpty { saved.removeValue(forKey: key.code) }
        else { saved[key.code] = cleaned }
        UserDefaults.standard.set(saved, forKey: storageKey)
    }
}

struct AdminPatch: Decodable, Identifiable, Hashable {
    let id: String
    let name: String
    let app_id: String?
    let category: String
    let version: Int
    let expires_at: String?
}
struct PatchAssignment: Encodable { let patch_id: String }
private func keyExpiry(_ value: String?) -> Date? {
    guard let value else { return nil }
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = f.date(from: value) { return date }
    f.formatOptions = [.withInternetDateTime]
    return f.date(from: value)
}
private extension AdminKey {
    var isExpired: Bool {
        guard !permanent, pending_activation != true, let expiry = keyExpiry(expires_at) else { return false }
        return expiry <= Date()
    }
}
struct BatchCreation: Encodable { let label: String; let days: Int?; let quantity: Int; let app_id: String }
struct BatchResult: Decodable { let quantity: Int; let keys: [AdminKey] }
struct SavedKeyBatch: Codable, Identifiable { let id: UUID; let name: String; let keyIDs: [String] }
struct KeyCreation: Encodable {
    let label: String
    let duration_seconds: Int?
    let app_id: String
    enum CodingKeys: String, CodingKey { case label, duration_seconds, days, app_id }
    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(label, forKey: .label)
        try c.encode(app_id, forKey: .app_id)
        try c.encodeIfPresent(duration_seconds, forKey: .duration_seconds)
        try c.encodeNil(forKey: .days)
    }
}
private func parseKeyDuration(_ text: String) -> Int? {
    let value = text.lowercased().filter { !$0.isWhitespace }
    guard !value.isEmpty else { return nil }
    var total = 0
    var digits = ""
    let units = ["d": 86400, "h": 3600, "m": 60, "s": 1]
    for char in value {
        if char.isASCII && char.isNumber { digits.append(char); continue }
        guard let multiplier = units[String(char)], let amount = Int(digits),
              amount <= 2147483647 / multiplier,
              total <= 2147483647 - amount * multiplier else { return nil }
        total += amount * multiplier
        digits = ""
    }
    return digits.isEmpty && total > 0 ? total : nil
}
struct KeyUpdate: Encodable { let action: String; let days: Int?; let hours: Int?; let minutes: Int? }

private enum AdminTokenStore {
    private static let service = "com.pantherkeygarden.admin"
    private static let account = "render-admin-token"
    static func load() -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let value = String(data: data, encoding: .utf8) else { return "" }
        return value
    }
    static func save(_ token: String) {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: account]
        if token.isEmpty { SecItemDelete(query as CFDictionary); return }
        let data = Data(token.utf8)
        let update: [String: Any] = [kSecValueData as String: data]
        if SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(add as CFDictionary, nil)
        }
    }
}

struct ResellerAccount: Decodable, Identifiable {
    let id: String
    let username: String
    let balance: Int
    let enabled: Bool
}
private struct ResellerPatchPanel: View {
    @ObservedObject var api: AdminAPI
    let reseller: ResellerAccount
    @State private var granted: Set<String> = []
    @State private var loading = false
    @State private var grantDays = 30
    @State private var expirations: [String: String] = [:]
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("PATCHES AUTORIZADOS").font(.caption.bold())
            Picker("Duración del permiso", selection: $grantDays) {
                Text("1 día").tag(1)
                Text("5 días").tag(5)
                Text("30 días").tag(30)
                Text("90 días").tag(90)
            }.pickerStyle(.menu)
            Button("Eliminar patches vencidos") {
                Task { await api.cleanupExpiredResellerPatches(reseller.id); await reload() }
            }.buttonStyle(.bordered)
            Text("Los permisos vencidos también se retiran automáticamente al consultar o usar un patch.")
                .font(.caption2).foregroundStyle(.secondary)
            ForEach(api.patches) { patch in
                HStack {
                    VStack(alignment: .leading) {
                        Text(patch.name).font(.subheadline)
                        Text(patch.category).font(.caption2).foregroundStyle(.secondary)
                        if let expiry = expirations[patch.id] {
                            Text("Vence: \(expiry.prefix(10))").font(.caption2).foregroundStyle(.orange)
                        }
                    }
                    Spacer()
                    Button(granted.contains(patch.id) ? "Quitar acceso" : "Autorizar") {
                        Task {
                            await api.setResellerPatch(reseller.id, patchID: patch.id, grant: !granted.contains(patch.id), days: grantDays)
                            await reload()
                        }
                    }.buttonStyle(.bordered).disabled(loading)
                }
            }
            if api.patches.isEmpty { Text("Sube primero tus patches en el menú Patches.").font(.caption) }
        }.task { await reload() }
    }
    private func reload() async {
        loading = true
        let items = await api.resellerGrantedPatches(reseller.id)
        granted = Set(items.map(\.id))
        expirations = Dictionary(uniqueKeysWithValues: items.compactMap { patch in
            patch.expires_at.map { (patch.id, $0) }
        })
        loading = false
    }
}

private struct ResellerCreateBody: Encodable { let username: String; let password: String }
private struct ResellerBalanceBody: Encodable { let delta: Int }
private struct ResellerStatusBody: Encodable { let enabled: Bool }
private struct ResellerPriceBody: Encodable { let credits: Int }

@MainActor final class AdminAPI: ObservableObject {
    @Published var server: String = UserDefaults.standard.string(forKey: "panther.admin.server") ?? "" {
        didSet { UserDefaults.standard.set(server, forKey: "panther.admin.server") }
    }
    @Published var token: String = AdminTokenStore.load() {
        didSet { AdminTokenStore.save(token) }
    }
    @Published var selectedApp = "panther_ios"
    @Published var keys: [AdminKey] = []
    @Published var patches: [AdminPatch] = []
    @Published var resellers: [ResellerAccount] = []
    @Published var message = "Configura tu servidor HTTPS y token de administrador."
    @Published var busy = false
    private func url(_ path: String) throws -> URL {
        guard server.hasPrefix("https://"), let url = URL(string: server.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path) else { throw NSError(domain:"Configura una URL HTTPS válida",code:1) }
        return url
    }
    func send(_ path: String, method: String = "GET", body: Data? = nil) async throws -> Data {
        var req = URLRequest(url:try url(path))
        req.httpMethod = method
        req.timeoutInterval = 30
        req.setValue("Bearer \(token)", forHTTPHeaderField:"Authorization")
        if let body {
            req.setValue("application/json",forHTTPHeaderField:"Content-Type")
            req.httpBody = body
        }
        let (data,response) = try await URLSession.shared.data(for:req)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain:"Error del servidor: HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)",code:2)
        }
        return data
    }
    func uploadReleaseIPA(_ source: URL) async throws -> Data {
        let scoped = source.startAccessingSecurityScopedResource()
        defer { if scoped { source.stopAccessingSecurityScopedResource() } }
        guard source.pathExtension.lowercased() == "ipa" else {
            throw NSError(domain: "Selecciona un archivo IPA", code: 1)
        }
        let boundary = UUID().uuidString
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: temp) }
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        try Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"release.ipa\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8).write(to: temp)
        let output = try FileHandle(forWritingTo: temp)
        defer { try? output.close() }
        try output.seekToEnd()
        var size = 0
        while let chunk = try input.read(upToCount: 1024 * 1024), !chunk.isEmpty {
            size += chunk.count
            guard size <= 512 * 1024 * 1024 else { throw NSError(domain: "IPA demasiado grande", code: 1) }
            try output.write(contentsOf: chunk)
        }
        try output.write(contentsOf: Data("\r\n--\(boundary)--\r\n".utf8))
        try output.synchronize()
        var req = URLRequest(url: try url("/admin/app/ipa"))
        req.httpMethod = "POST"
        req.timeoutInterval = 600
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        let (data, response) = try await URLSession.shared.upload(for: req, fromFile: temp)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "Error HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)", code: 1)
        }
        return data
    }
    func galleryUpload(edition: String, title: String, image: Data) async throws {
        var c = URLComponents(url: try url("/admin/resources"), resolvingAgainstBaseURL: false)!
        c.queryItems = [URLQueryItem(name: "edition", value: edition), URLQueryItem(name: "title", value: title)]
        let boundary = UUID().uuidString
        var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"image.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n".utf8)
        body.append(image)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        var req = URLRequest(url: c.url!)
        req.httpMethod = "POST"
        req.timeoutInterval = 90
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        let (_, response) = try await URLSession.shared.upload(for: req, from: body)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "Error HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)", code: 1)
        }
    }
    func sendJSON<T: Encodable>(_ path: String, method: String, body: T) async throws -> Data {
        try await send(path, method:method, body:JSONEncoder().encode(body))
    }
    func resellerGrantedPatches(_ id: String) async -> [AdminPatch] {
        do { return try JSONDecoder().decode([AdminPatch].self, from: try await send("/admin/resellers/\(id)/patches")) }
        catch { message = "No se pudieron cargar los patches: \(error.localizedDescription)"; return [] }
    }
    func setResellerPatch(_ id: String, patchID: String, grant: Bool, days: Int = 30) async {
        do {
            let body: Data? = grant ? try JSONSerialization.data(withJSONObject: ["days": days]) : nil
            _ = try await send("/admin/resellers/\(id)/patches/\(patchID)", method: grant ? "POST" : "DELETE", body: body)
            message = grant ? "Patch autorizado al revendedor." : "Acceso al patch retirado."
        } catch { message = "Error de permisos: \(error.localizedDescription)" }
    }
    func cleanupExpiredResellerPatches(_ id: String) async {
        do {
            _ = try await send("/admin/resellers/\(id)/patches/cleanup-expired", method: "POST")
            message = "Permisos de patches vencidos eliminados."
        } catch { message = "Error al limpiar permisos: \(error.localizedDescription)" }
    }
    func loadResellers() async {
        do { resellers = try JSONDecoder().decode([ResellerAccount].self, from: try await send("/admin/resellers")) }
        catch { message = "Revendedores: \(error.localizedDescription)" }
    }
    func createReseller(username: String, password: String) async {
        do {
            _ = try await sendJSON("/admin/resellers", method: "POST", body: ResellerCreateBody(username: username, password: password))
            message = "Cuenta de revendedor creada."
            await loadResellers()
        } catch { message = "No se pudo crear: \(error.localizedDescription)" }
    }
    func adjustReseller(_ id: String, delta: Int) async {
        do {
            _ = try await sendJSON("/admin/resellers/\(id)/balance", method: "POST", body: ResellerBalanceBody(delta: delta))
            message = "Saldo actualizado."
            await loadResellers()
        } catch { message = "No se pudo modificar el saldo: \(error.localizedDescription)" }
    }
    func setResellerEnabled(_ id: String, enabled: Bool) async {
        do {
            _ = try await sendJSON("/admin/resellers/\(id)/status", method: "POST", body: ResellerStatusBody(enabled: enabled))
            message = enabled ? "Cuenta activada." : "Cuenta suspendida."
            await loadResellers()
        } catch { message = "No se pudo cambiar el estado: \(error.localizedDescription)" }
    }
    func setResellerPrice(days: Int, credits: Int) async {
        do {
            _ = try await sendJSON("/admin/reseller-prices/\(days)", method: "PUT", body: ResellerPriceBody(credits: credits))
            message = "Precio de \(days) días actualizado."
        } catch { message = "No se pudo cambiar el precio: \(error.localizedDescription)" }
    }
    func reload() async {
        busy = true; defer { busy = false }
        do {
            async let k = send("/admin/keys?app_id=\(selectedApp)")
            async let p = send("/admin/patches?app_id=\(selectedApp)")
            keys = try JSONDecoder().decode([AdminKey].self, from: await k)
            patches = try JSONDecoder().decode([AdminPatch].self, from: await p)
            message = "Conectado. \(keys.count) keys · \(patches.count) patches."
        } catch { message = error.localizedDescription }
    }
    func create(duration: Int?, label: String) async {
        do { _ = try await sendJSON("/admin/keys",method:"POST",body:KeyCreation(label:label,duration_seconds:duration,app_id:selectedApp)); await reload() }
        catch { message = error.localizedDescription }
    }
    func createBatch(days: Int?, label: String, quantity: Int) async -> [AdminKey]? {
        busy = true; defer { busy = false }
        do {
            let data = try await sendJSON("/admin/keys/batch", method: "POST", body: BatchCreation(label: label, days: days, quantity: quantity, app_id: selectedApp))
            let result = try JSONDecoder().decode(BatchResult.self, from: data)
            await reload()
            message = "Paquete creado: \(result.quantity) keys."
            return result.keys
        } catch { message = error.localizedDescription; return nil }
    }
    func deleteSelected(_ ids: Set<String>) async {
        guard !ids.isEmpty else { return }
        busy = true; defer { busy = false }
        do {
            let latest = try JSONDecoder().decode([AdminKey].self, from: await send("/admin/keys?app_id=\(selectedApp)"))
            var removed = 0
            var failed = 0
            for key in latest where ids.contains(key.id) {
                do { _ = try await send("/admin/keys/\(key.id)", method: "DELETE"); removed += 1 }
                catch { failed += 1 }
            }
            await reload()
            message = "Eliminadas: \(removed). Errores: \(failed)."
        } catch { message = error.localizedDescription }
    }
    func deleteExpired(_ ids: Set<String>) async {
        busy = true; defer { busy = false }
        do {
            let latest = try JSONDecoder().decode([AdminKey].self, from: await send("/admin/keys?app_id=\(selectedApp)"))
            var removed = 0; var failed = 0
            for key in latest where ids.contains(key.id) && key.isExpired {
                do { _ = try await send("/admin/keys/\(key.id)", method: "DELETE"); removed += 1 }
                catch { failed += 1 }
            }
            await reload()
            message = "Eliminadas: \(removed). Errores: \(failed)."
        } catch { message = error.localizedDescription }
    }
    func update(_ key: AdminKey, action: String, days: Int? = nil, hours: Int? = nil, minutes: Int? = nil) async {
        do { _ = try await sendJSON("/admin/keys/\(key.id)/change",method:"POST",body:KeyUpdate(action:action,days:days,hours:hours,minutes:minutes)); await reload() }
        catch { message = error.localizedDescription }
    }
    func delete(_ key: AdminKey) async {
        do { _ = try await send("/admin/keys/\(key.id)",method:"DELETE"); await reload() }
        catch { message = error.localizedDescription }
    }
    func assignments(_ key: AdminKey) async -> [AdminPatch] {
        do { return try JSONDecoder().decode([AdminPatch].self,from:await send("/admin/keys/\(key.id)/patches")) }
        catch { message = error.localizedDescription; return [] }
    }
    func assign(_ patch: AdminPatch, key: AdminKey) async {
        do { _ = try await sendJSON("/admin/keys/\(key.id)/patches",method:"POST",body:PatchAssignment(patch_id:patch.id)); await reload() }
        catch { message = error.localizedDescription }
    }
    func unassign(_ patch: AdminPatch, key: AdminKey) async {
        do { _ = try await send("/admin/keys/\(key.id)/patches/\(patch.id)",method:"DELETE"); await reload() }
        catch { message = error.localizedDescription }
    }
    func deletePatch(_ patch: AdminPatch) async {
        do { _ = try await send("/admin/patches/\(patch.id)", method: "DELETE"); await reload() }
        catch { message = error.localizedDescription }
    }
    func all(_ patch: AdminPatch, remove: Bool) async {
        do {
            _ = try await send("/admin/patches/\(patch.id)/all",method:remove ? "DELETE" : "POST")
            await reload()
        } catch { message = error.localizedDescription }
    }
    func upload(_ file: URL, name: String, category: String, replace: AdminPatch? = nil) async {
        busy = true; defer { busy = false }
        defer { try? FileManager.default.removeItem(at: file) }
        do {
            let data = try Data(contentsOf: file)
            guard file.pathExtension.lowercased() == "3105", !data.isEmpty, data.count <= 20*1024*1024 else {
                message = "Selecciona un archivo .3105 de hasta 20 MB."; return
            }
            let path = replace.map { "/admin/patches/\($0.id)" } ?? "/admin/patches"
            var components = URLComponents(url: try url(path), resolvingAgainstBaseURL: false)!
            if replace == nil {
                components.queryItems = [URLQueryItem(name: "name", value: name.trimmingCharacters(in: .whitespacesAndNewlines)), URLQueryItem(name: "category", value: category), URLQueryItem(name: "app_id", value: selectedApp)]
            }
            let boundary = UUID().uuidString
            var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"patch.3105\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8)
            body.append(data)
            body.append(Data("\r\n--\(boundary)--\r\n".utf8))
            var req = URLRequest(url: components.url!)
            req.httpMethod = replace == nil ? "POST" : "PUT"
            req.timeoutInterval = 90
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
            let (responseData, response) = try await URLSession.shared.upload(for: req, from: body)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                let detail = String(data: responseData, encoding: .utf8) ?? "Sin detalles"
                message = "Error al subir: HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0) · \(detail.prefix(240))"
                return
            }
            await reload()
            message = replace == nil ? "Patch subido al servidor. Asígnalo a una key o a todos." : "Archivo reemplazado correctamente."
        } catch { message = "Error al subir archivo: \(error.localizedDescription)" }
    }
}

@main struct PantherAdminApp: App {
    var body: some Scene { WindowGroup { AdminHome().statusBarHidden(true) } }
}


private enum PantherStyle {
    static let bg = Color(red: 0.005, green: 0.014, blue: 0.04)
    static let panel = Color(red: 0.015, green: 0.045, blue: 0.10)
    static let blue = Color(red: 0.02, green: 0.64, blue: 1)
    static let pale = Color(red: 0.72, green: 0.84, blue: 1)
}

private struct NeonPanel<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 20).fill(PantherStyle.panel))
            .overlay(RoundedRectangle(cornerRadius: 20).stroke(PantherStyle.blue.opacity(0.85), lineWidth: 1.2))
            .shadow(color: PantherStyle.blue.opacity(0.15), radius: 9)
    }
}

private struct NeonButton: View {
    let title: String
    let symbol: String
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Label(title, systemImage: symbol)
                .font(.system(size: 15, weight: .bold))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 13)
                .foregroundStyle(.white)
                .background(LinearGradient(colors: [.blue, PantherStyle.blue], startPoint: .bottom, endPoint: .top))
                .clipShape(RoundedRectangle(cornerRadius: 12))
        }
        .buttonStyle(.plain)
    }
}

private struct MenuTile: View {
    let title: String
    let subtitle: String
    let icon: String
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 15) {
                Image(systemName: icon).font(.system(size: 27)).foregroundStyle(PantherStyle.blue).frame(width: 38)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.system(size: 16, weight: .heavy)).foregroundStyle(.white)
                    Text(subtitle).font(.system(size: 12)).foregroundStyle(PantherStyle.pale)
                }
                Spacer(minLength: 3)
                Image(systemName: "chevron.right").foregroundStyle(PantherStyle.pale)
            }
            .padding(14)
            .background(RoundedRectangle(cornerRadius: 16).fill(PantherStyle.panel))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(PantherStyle.blue, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

private struct AppBuildPolicy: Codable {
    var enabled: Bool
    var minimum_build: Int
    var latest_build: Int
    var download_url: String
}

private struct ReleaseIPA: Decodable { let filename: String; let size_bytes: Int64 }
private struct ReleaseIPAResponse: Decodable { let ipa: ReleaseIPA? }
private struct AppVersionControl: View {
    @ObservedObject var api: AdminAPI
    @State private var policy: AppBuildPolicy?
    @State private var minimum = ""
    @State private var latest = ""
    @State private var link = ""
    @State private var enabled = false
    @State private var busy = false
    @State private var confirm = false
    @State private var status = ""
    @State private var ipa: ReleaseIPA?
    @State private var picker = false
    @State private var selectedIPA: URL?
    @State private var confirmUpload = false

    private var draft: AppBuildPolicy? {
        guard let min = Int(minimum), let max = Int(latest),
              min >= 1, max >= min, max <= 2147483647 else { return nil }
        let clean = link.trimmingCharacters(in: .whitespacesAndNewlines)
        if enabled || !clean.isEmpty {
            guard let url = URLComponents(string: clean), url.scheme == "https",
                  let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
                  clean.count <= 1000 else { return nil }
        }
        return AppBuildPolicy(enabled: enabled, minimum_build: min, latest_build: max, download_url: clean)
    }

    var body: some View {
        ScrollView {
            NeonPanel {
                VStack(alignment: .leading, spacing: 14) {
                    Text("CONTROL DE VERSIONES").font(.headline)
                    if let policy {
                        Label(policy.enabled ? "Bloqueo activo" : "Bloqueo desactivado",
                              systemImage: policy.enabled ? "lock.fill" : "lock.open")
                            .foregroundStyle(policy.enabled ? Color.red : Color.green)
                        Text("Compilación mínima permitida").font(.caption)
                        TextField("Número de build", text: $minimum).keyboardType(.numberPad).pantherInput()
                        Text("Última compilación publicada").font(.caption)
                        TextField("Número de build", text: $latest).keyboardType(.numberPad).pantherInput()
                        TextField("Enlace HTTPS de descarga", text: $link)
                            .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled().pantherInput()
                        Toggle("Bloquear versiones antiguas", isOn: $enabled)
                        Text("Activa el bloqueo solo después de publicar y probar la nueva IPA. Las keys no se eliminan.").font(.caption)
                        NeonButton(title: "GUARDAR CAMBIOS", symbol: "checkmark.shield") {
                            if enabled { confirm = true }
                            else { Task { await save() } }
                        }.disabled(busy || draft == nil)
                    }
                    Divider()
                    Text("IPA DE ACTUALIZACIÓN").font(.headline)
                    if let ipa {
                        Text(ipa.filename)
                        Text(ByteCountFormatter.string(fromByteCount: ipa.size_bytes, countStyle: .file)).font(.caption)
                    } else {
                        Text("No hay IPA publicada o no se pudo consultar.").font(.caption)
                    }
                    NeonButton(title: ipa == nil ? "SUBIR IPA" : "REEMPLAZAR IPA", symbol: "square.and.arrow.up") {
                        picker = true
                    }.disabled(busy)
                    Button("Consultar servidor") { Task { await load() } }.disabled(busy)
                    if busy { ProgressView() }
                    Text(status).font(.caption)
                }
            }.padding()
        }
        .background(PantherStyle.bg.ignoresSafeArea())
        .navigationTitle("Versiones de app")
        .task { await load() }
        .sheet(isPresented: $picker, onDismiss: {
            if selectedIPA != nil { confirmUpload = true }
        }) {
            PantherDocumentPicker { result in
                if case .success(let url) = result { selectedIPA = url }
                picker = false
            }
        }
        .alert("¿Publicar esta IPA?", isPresented: $confirmUpload) {
            Button("Publicar") {
                if let file = selectedIPA { Task { await upload(file) } }
                selectedIPA = nil
            }
            Button("Cancelar", role: .cancel) { selectedIPA = nil }
        } message: {
            Text("Reemplazará el archivo disponible para descarga. El bloqueo de versiones se configura por separado.")
        }
        .confirmationDialog("¿Bloquear compilaciones antiguas y clientes sin número de build?", isPresented: $confirm, titleVisibility: .visible) {
            Button("Activar bloqueo", role: .destructive) { Task { await save() } }
            Button("Cancelar", role: .cancel) {}
        }
    }

    private func apply(_ value: AppBuildPolicy) {
        policy = value
        minimum = String(value.minimum_build)
        latest = String(value.latest_build)
        link = value.download_url.isEmpty ? "https://t.me/+6L89Qcso3w9kN2Yx" : value.download_url
        enabled = value.enabled
    }
    private func load() async {
        busy = true; defer { busy = false }
        do {
            apply(try JSONDecoder().decode(AppBuildPolicy.self, from: await api.send("/admin/app/version")))
            ipa = try JSONDecoder().decode(ReleaseIPAResponse.self, from: await api.send("/admin/app/ipa")).ipa
            status = "Configuración del servidor cargada."
        } catch { status = error.localizedDescription }
    }
    private func upload(_ file: URL) async {
        busy = true; defer { busy = false }
        do {
            ipa = try JSONDecoder().decode(ReleaseIPAResponse.self, from: await api.uploadReleaseIPA(file)).ipa
            link = api.server.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/v1/app/ipa"
            status = "IPA publicada. Guarda la configuración para usar el nuevo enlace."
        } catch { status = error.localizedDescription }
    }
    private func save() async {
        guard let draft else { return }
        busy = true; defer { busy = false }
        do {
            apply(try JSONDecoder().decode(AppBuildPolicy.self, from: await api.sendJSON("/admin/app/version", method: "PUT", body: draft)))
            status = "Configuración guardada en el servidor."
        } catch { status = error.localizedDescription }
    }
}

private enum AdminTab: String, CaseIterable {
    case home = "Inicio", keys = "Keys", patches = "Patches", resellers = "Revendedores", activity = "Actividad", settings = "Ajustes"
    var symbol: String {
        switch self {
        case .home: return "house.fill"
        case .keys: return "key.fill"
        case .patches: return "square.stack.3d.up.fill"
        case .resellers: return "person.2.fill"
        case .activity: return "chart.bar.fill"
        case .settings: return "gearshape.fill"
        }
    }
}


/// Selector nativo de iOS: se presenta como hoja independiente del NavigationStack.
private struct PantherDocumentPicker: UIViewControllerRepresentable {
    let onPick: (Result<URL, Error>) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (Result<URL, Error>) -> Void
        init(onPick: @escaping (Result<URL, Error>) -> Void) { self.onPick = onPick }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { onPick(.success(url)) }
        }
    }
}

struct AdminHome: View {
    @StateObject private var api = AdminAPI()
    @State private var tab: AdminTab = .home
    @State private var resellerUsername = ""
    @State private var resellerPassword = ""
    @State private var resellerDelta: [String: String] = [:]
    @State private var resellerPrices: [Int: String] = [1:"1",5:"3",30:"10"]
    @State private var label = ""
    @State private var keyDuration = "30d"
    @State private var permanent = false
    @State private var batchName = ""
    @State private var batchQuantity = "50"
    @State private var batchDays = "7"
    @State private var batchPermanent = false
    @State private var batches: [SavedKeyBatch] = []
    @State private var expandedBatches: Set<UUID> = []
    @State private var selectedKeys: Set<String> = []
    @State private var pendingDeletionIDs: Set<String> = []
    @State private var confirmSelectedDeletion = false
    @State private var selectedExpired: Set<String> = []
    @State private var confirmExpired = false
    private var batchStorage: String { "panther.admin.batches.v1." + api.server + "." + api.selectedApp }
    private func loadBatches() {
        batches = (try? JSONDecoder().decode([SavedKeyBatch].self, from: UserDefaults.standard.data(forKey: batchStorage) ?? Data())) ?? []
    }
    private func saveBatches() {
        if let data = try? JSONEncoder().encode(batches) { UserDefaults.standard.set(data, forKey: batchStorage) }
    }
    // Server-backed groups survive reinstalls and work on other admin devices.
    // Legacy local batches remain visible while their old keys still exist.
    private var allBatches: [SavedKeyBatch] {
        let grouped = Dictionary(grouping: api.keys.filter { $0.batch_id != nil }, by: { $0.batch_id! })
        let remote: [SavedKeyBatch] = grouped.compactMap { batchID, keys in
            guard let id = UUID(uuidString: batchID), let first = keys.first else { return nil }
            return SavedKeyBatch(id: id, name: first.label, keyIDs: keys.map { $0.id })
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let remoteKeyIDs = Set(remote.flatMap { $0.keyIDs })
        let existingKeyIDs = Set(api.keys.map { $0.id })
        let legacy = batches.filter {
            let ids = Set($0.keyIDs)
            return !ids.isDisjoint(with: existingKeyIDs) && ids.isDisjoint(with: remoteKeyIDs)
        }
        return remote + legacy
    }
    private var batchKeyIDs: Set<String> { Set(allBatches.flatMap { $0.keyIDs }) }
    private var normalKeys: [AdminKey] { api.keys.filter { !batchKeyIDs.contains($0.id) } }

    private func selectForDeletion(_ ids: Set<String>) {
        guard !ids.isEmpty else { return }
        pendingDeletionIDs = ids
        confirmSelectedDeletion = true
    }
    private func selectableKeyRow(_ key: AdminKey) -> some View {
        HStack(spacing: 10) {
            Button {
                if selectedKeys.contains(key.id) { selectedKeys.remove(key.id) }
                else { selectedKeys.insert(key.id) }
            } label: {
                Image(systemName: selectedKeys.contains(key.id) ? "checkmark.square.fill" : "square")
                    .font(.system(size: 22))
                    .foregroundStyle(PantherStyle.blue)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(selectedKeys.contains(key.id) ? "Quitar selección" : "Seleccionar key")
            NavigationLink {
                KeyDetail(api: api, key: key)
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "key.fill").foregroundStyle(PantherStyle.blue)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(KeyOwnerNames.name(for: key).isEmpty ? "Sin nombre" : KeyOwnerNames.name(for: key))
                            .font(.system(size: 15, weight: .bold)).foregroundStyle(.white)
                        Text(key.code).font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(PantherStyle.pale)
                        KeyCountdown(expiresAt: key.expires_at, permanent: key.permanent,
                                     pending: key.pending_activation == true, pendingSeconds: key.pending_seconds)
                            .font(.caption).foregroundStyle(PantherStyle.pale)
                        Text(key.revoked ? "Revocada" : key.pending_activation == true ? "Sin activar" : key.isExpired ? "Vencida" : "Activa")
                            .font(.caption).foregroundStyle(key.revoked ? .red : .green)
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right").foregroundStyle(PantherStyle.pale)
                }
                .padding(12)
                .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 15))
                .overlay(RoundedRectangle(cornerRadius: 15).stroke(PantherStyle.blue.opacity(0.7)))
            }
            .buttonStyle(.plain)
        }
    }
    @State private var category = "PACK"
    @State private var patchTab = "PACK"
    private let patchTabs = ["PACK", "PJ", "ARM"]
    private var selectedPatches: [AdminPatch] {
        api.patches.filter { patch in
            // Legacy avatar categories belong to PACK.
            let legacy = ["HEAD", "CUELLO", "PECHO", "SINTURA"]
            let normalized = patch.category.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            return patchTab == "PACK" ? (normalized == "PACK" || legacy.contains(normalized)) : normalized == patchTab
        }
    }
    @State private var patchName = ""
    @State private var pendingPatchFile: URL?
    @State private var importing = false
    @State private var replacePatch: AdminPatch?
    @State private var connected = false
    @State private var showToken = false
    @State private var showDevices = false
    @State private var showVersions = false
    @State private var showAllPatches = false
    @State private var patchToDelete: AdminPatch?
    @State private var patchForKey: AdminPatch?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ScrollView {
                    VStack(spacing: 15) {
                        HStack(spacing: 10) {
                            Text("Aplicación").font(.subheadline.bold()).foregroundStyle(.white)
                            Picker("Aplicación", selection: $api.selectedApp) {
                                Text("Panther iOS").tag("panther_ios")
                                Text("FAMILY JPT").tag("family_jpt")
                            }
                            .pickerStyle(.menu)
                            .tint(.cyan)
                        }
                        .padding(12)
                        .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 12))
                        .onChange(of: api.selectedApp) { _ in
                            selectedKeys.removeAll()
                            selectedExpired.removeAll()
                            loadBatches()
                            Task { await api.reload() }
                        }
                        if tab == .home { homeContent }
                        if tab == .keys { keysContent }
                        if tab == .patches { patchesContent }
                        if tab == .resellers { resellerContent }
                        if tab == .activity { activityContent }
                        if tab == .settings { settingsContent }
                    }
                    .padding(.horizontal, 12)
                    .padding(.top, 0)
                    .padding(.bottom, 24)
                    .frame(maxWidth: .infinity, alignment: .top)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                .scrollIndicators(.hidden)
                tabBar
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .background {
                ZStack {
                    PantherStyle.bg.ignoresSafeArea()
                    Image("PantherAdminAtmosphere").resizable().scaledToFill().ignoresSafeArea().opacity(0.13).allowsHitTesting(false)
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .preferredColorScheme(.dark)
            .sheet(isPresented: $importing) {
                PantherDocumentPicker { result in
                    importing = false
                    switch result {
                    case .success(let file):
                        guard file.pathExtension.lowercased() == "3105" else {
                            api.message = "Selecciona un archivo con extensión .3105."
                            return
                        }
                        let access = file.startAccessingSecurityScopedResource()
                        defer { if access { file.stopAccessingSecurityScopedResource() } }
                        do {
                            let copy = FileManager.default.temporaryDirectory
                                .appendingPathComponent(UUID().uuidString)
                                .appendingPathExtension("3105")
                            try FileManager.default.copyItem(at: file, to: copy)
                            let selectedName = file.deletingPathExtension().lastPathComponent
                            if let replacement = replacePatch {
                                Task { await api.upload(copy, name: replacement.name, category: replacement.category, replace: replacement) }
                            } else {
                                if let old = pendingPatchFile { try? FileManager.default.removeItem(at: old) }
                                pendingPatchFile = copy
                                if patchName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { patchName = selectedName }
                            }
                        } catch {
                            api.message = "No se pudo leer el archivo: \\(error.localizedDescription)"
                        }
                    case .failure(let error):
                        api.message = "No se pudo seleccionar el archivo: \\(error.localizedDescription)"
                    }
                }
            }
            .onOpenURL { incomingURL in
                guard incomingURL.pathExtension.lowercased() == "3105" else {
                    api.message = "El archivo debe tener extensión .3105."
                    return
                }
                let scoped = incomingURL.startAccessingSecurityScopedResource()
                defer { if scoped { incomingURL.stopAccessingSecurityScopedResource() } }
                do {
                    let temp = FileManager.default.temporaryDirectory
                        .appendingPathComponent(UUID().uuidString)
                        .appendingPathExtension("3105")
                    try FileManager.default.copyItem(at: incomingURL, to: temp)
                    let incomingName = incomingURL.deletingPathExtension().lastPathComponent
                    // Importar desde Archivos envía el patch al servidor con la categoría actual.
                    // El administrador puede asignarlo después de la subida.
                    tab = .patches
                    api.message = "Importando \(incomingURL.lastPathComponent)…"
                    if let old = pendingPatchFile { try? FileManager.default.removeItem(at: old) }
                    pendingPatchFile = temp
                    if patchName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { patchName = incomingName }
                    api.message = "Archivo seleccionado. Edita el nombre y pulsa Subir."
                } catch {
                    api.message = "No se pudo importar el archivo: \(error.localizedDescription)"
                }
            }
            .sheet(item: $patchForKey) { patch in
                PatchKeyPicker(api: api, patch: patch)
            }
            .confirmationDialog("¿Eliminar este patch y sus asignaciones de todas las keys?", isPresented: Binding(get: { patchToDelete != nil }, set: { if !$0 { patchToDelete = nil } })) {
                if let patch = patchToDelete {
                    Button("Eliminar definitivamente", role: .destructive) {
                        patchToDelete = nil
                        Task { await api.deletePatch(patch) }
                    }
                }
                Button("Cancelar", role: .cancel) { patchToDelete = nil }
            }
            .onChange(of: api.message) { newMessage in
                connected = newMessage.hasPrefix("Conectado.")
            }
        }
        .tint(PantherStyle.blue)
    }

    private var header: some View {
        VStack(spacing: 0) {
            GeometryReader { proxy in
                Image("PantherAdminHeader")
                    .resizable()
                    .scaledToFill()
                    .frame(width: proxy.size.width, height: proxy.size.height)
                    .clipped()
            }
            .frame(height: 132)
            .accessibilityLabel("Panther Admin")
        }
    }

    private var connectionPanel: some View {
        NeonPanel {
            VStack(alignment: .leading, spacing: 12) {
                Label("CONEXIÓN DEL SERVIDOR", systemImage: "server.rack")
                    .font(.system(size: 16, weight: .heavy))
                    .foregroundStyle(.white)
                Text("URL del servidor (HTTPS)").font(.caption).foregroundStyle(PantherStyle.pale)
                TextField("https://tu-servidor.com", text: $api.server)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .pantherInput()
                HStack {
                    Group {
                        if showToken { TextField("Token administrador", text: $api.token) }
                        else { SecureField("Token administrador", text: $api.token) }
                    }
                    Button { showToken.toggle() } label: {
                        Image(systemName: showToken ? "eye.slash" : "eye")
                    }
                }
                .pantherInput()
                NeonButton(title: api.busy ? "CONECTANDO..." : "CONECTAR Y ACTUALIZAR", symbol: "link") {
                    Task { await api.reload() }
                }
                .disabled(api.busy)
            }
        }
    }

    private var statusPanel: some View {
        HStack(spacing: 10) {
            Image(systemName: connected ? "checkmark.circle.fill" : "circle.dotted")
                .foregroundStyle(connected ? .green : .orange)
            Text(connected ? "SISTEMA EN LÍNEA" : "SIN CONEXIÓN")
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(connected ? .green : .orange)
            Spacer()
            if api.busy { ProgressView().tint(PantherStyle.blue) }
        }
        .padding(14)
        .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(connected ? Color.green : PantherStyle.blue.opacity(0.6)))
    }

    private var homeContent: some View {
        VStack(spacing: 12) {
            header
            connectionPanel
            statusPanel
            MenuTile(title: "REVENDEDORES", subtitle: "Crear cuentas, saldo y autorizar patches", icon: "person.2.fill") { tab = .resellers }
            MenuTile(title: "ADMINISTRAR KEYS", subtitle: "Crear, editar, renovar y revocar keys", icon: "key.horizontal.fill") { tab = .keys }
            NavigationLink {
                AdminGalleryView(api: api)
                    .toolbar(.visible, for: .navigationBar)
            } label: {
                Label("RECURSOS · FF / MAX", systemImage: "photo.on.rectangle")
                    .font(.headline).foregroundStyle(PantherStyle.blue)
                    .frame(maxWidth: .infinity).padding(16)
                    .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 16))
            }
            .buttonStyle(.plain)
            MenuTile(title: "ADMINISTRAR PATCHES", subtitle: "Subir, reemplazar y asignar archivos .3105", icon: "square.stack.3d.up.fill") { tab = .patches }
            NavigationLink {
                AppVersionControl(api: api).toolbar(.visible, for: .navigationBar)
            } label: {
                Label("CONTROL DE VERSIONES DE APP", systemImage: "lock.shield")
                    .font(.headline).foregroundStyle(PantherStyle.blue)
                    .frame(maxWidth: .infinity).padding(16)
                    .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 16))
            }.buttonStyle(.plain)
            MenuTile(title: "VERSIONES DE PATCH", subtitle: "Reemplazar archivos y consultar versiones", icon: "clock.arrow.circlepath") { tab = .patches; showVersions = true }
            MenuTile(title: "DISPOSITIVOS VINCULADOS", subtitle: "Ver y restablecer dispositivos por key", icon: "iphone") { tab = .keys; showDevices = true }
            MenuTile(title: "HISTORIAL DE ACTIVIDAD", subtitle: "Estado y registros del sistema", icon: "chart.bar.fill") { tab = .activity }
            quickKey
        }
    }

    private var quickKey: some View {
        NeonPanel {
            VStack(alignment: .leading, spacing: 12) {
                Text("CREAR KEY RÁPIDA").font(.system(size: 18, weight: .heavy))
                TextField("Etiqueta (ej: Usuario 1)", text: $label).pantherInput()
                Toggle("Key permanente", isOn: $permanent).tint(PantherStyle.blue)
                if !permanent {
                    TextField("Duración: 1d 1h 1m 1s", text: $keyDuration).pantherInput()
                }
                NeonButton(title: "GENERAR KEY", symbol: "plus.circle.fill") {
                    guard permanent || parseKeyDuration(keyDuration) != nil else { return }
                    Task { await api.create(duration: permanent ? nil : parseKeyDuration(keyDuration), label: label) }
                }
                .disabled(api.busy || api.server.isEmpty || api.token.isEmpty)
            }
        }
    }

    private var batchPanel: some View {
        NeonPanel {
            VStack(alignment: .leading, spacing: 12) {
                Text("PAQUETES DE KEYS").font(.headline)
                TextField("Nombre del paquete", text: $batchName).pantherInput()
                TextField("Cantidad (1–1000)", text: $batchQuantity).keyboardType(.numberPad).pantherInput()
                Toggle("Permanentes", isOn: $batchPermanent)
                if !batchPermanent {
                    TextField("Duración en días", text: $batchDays).keyboardType(.numberPad).pantherInput()
                }
                Text("El tiempo comienza con la primera activación en la app.").font(.caption)
                NeonButton(title: "GENERAR PAQUETE", symbol: "square.stack.fill") {
                    guard let quantity = Int(batchQuantity), (1...1000).contains(quantity) else { return }
                    let name = batchName.trimmingCharacters(in: .whitespacesAndNewlines)
                    let duration = batchPermanent ? nil : Int(batchDays)
                    guard !name.isEmpty, name.count <= 120,
                          batchPermanent || (duration.map { (1...24855).contains($0) } ?? false) else { return }
                    Task { _ = await api.createBatch(days: duration, label: name, quantity: quantity) }
                }
                .disabled(api.busy || api.server.isEmpty || api.token.isEmpty ||
                          batchName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ||
                          batchName.count > 120 ||
                          !(Int(batchQuantity).map { (1...1000).contains($0) } ?? false) ||
                          (!batchPermanent && !(Int(batchDays).map { (1...24855).contains($0) } ?? false)))
                if allBatches.isEmpty {
                    Text("Todavía no hay paquetes. Crea uno para ver sus keys aquí.")
                        .font(.caption).foregroundStyle(PantherStyle.pale)
                }
                ForEach(allBatches) { batch in
                    let keys = api.keys.filter { batch.keyIDs.contains($0.id) }
                    let packageSelection = selectedKeys.intersection(Set(keys.map { $0.id }))
                    let expanded = expandedBatches.contains(batch.id)
                    VStack(alignment: .leading, spacing: 8) {
                        Button {
                            if expanded { expandedBatches.remove(batch.id) }
                            else { expandedBatches.insert(batch.id) }
                        } label: {
                            HStack {
                                Image(systemName: "shippingbox.fill").foregroundStyle(PantherStyle.blue)
                                Text(batch.name).font(.headline).foregroundStyle(.white)
                                Spacer()
                                Text("\(keys.count) keys").font(.caption)
                                Image(systemName: expanded ? "chevron.up" : "chevron.down")
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(expanded ? "Ocultar paquete \(batch.name)" : "Mostrar paquete \(batch.name)")
                        Button {
                            UIPasteboard.general.string = keys.map { $0.code }.joined(separator: "\n")
                            api.message = "\(keys.count) keys copiadas, una por línea."
                        } label: {
                            Label("Copiar todas las keys", systemImage: "doc.on.doc")
                        }.disabled(keys.isEmpty)
                        if expanded {
                            HStack {
                                Button("Seleccionar todas") { selectedKeys.formUnion(keys.map { $0.id }) }
                                Button("Quitar selección") { selectedKeys.subtract(keys.map { $0.id }) }
                            }
                            .font(.caption)
                            ForEach(keys) { key in selectableKeyRow(key) }
                            Button("Eliminar seleccionadas (\(packageSelection.count))", role: .destructive) {
                                selectForDeletion(packageSelection)
                            }
                            .disabled(packageSelection.isEmpty || api.busy)
                        }
                    }
                    .padding(12)
                    .background(PantherStyle.bg.opacity(0.7), in: RoundedRectangle(cornerRadius: 12))
                }
            }
        }
        .onAppear { loadBatches() }
        .onChange(of: api.server) { _ in loadBatches(); expandedBatches.removeAll(); selectedKeys.removeAll(); selectedExpired.removeAll() }
    }
    private var expiredPanel: some View {
        NeonPanel {
            VStack(alignment: .leading, spacing: 10) {
                Text("KEYS VENCIDAS").font(.headline)
                Button("Seleccionar todas las vencidas") { selectedExpired = Set(normalKeys.filter { $0.isExpired }.map(\.id)) }
                Button("Quitar selección") { selectedExpired.removeAll() }
                ForEach(normalKeys.filter { $0.isExpired }) { key in
                    Button {
                        if selectedExpired.contains(key.id) { selectedExpired.remove(key.id) } else { selectedExpired.insert(key.id) }
                    } label: {
                        Label(key.code, systemImage: selectedExpired.contains(key.id) ? "checkmark.square.fill" : "square")
                    }
                }
                Button("Borrar seleccionadas (\(selectedExpired.count))", role: .destructive) { confirmExpired = true }
                    .disabled(selectedExpired.isEmpty || api.busy)
            }
        }.alert("¿Eliminar las keys vencidas seleccionadas?", isPresented: $confirmExpired) {
            Button("Cancelar", role: .cancel) {}
            Button("Eliminar", role: .destructive) {
                let ids = selectedExpired
                Task { await api.deleteExpired(ids); selectedExpired.removeAll() }
            }
        } message: { Text("Esta acción no se puede deshacer. Se comprobará el vencimiento antes de eliminar.") }
    }
    private var keysContent: some View {
        VStack(spacing: 14) {
            sectionHeader("ADMINISTRAR KEYS", subtitle: "\(api.keys.count) keys registradas")
            quickKey
            batchPanel
            expiredPanel
            if showDevices {
                NeonPanel {
                    Text("DISPOSITIVOS VINCULADOS").font(.headline)
                    Text("\(api.keys.filter { $0.device_bound }.count) keys con dispositivo vinculado")
                        .font(.subheadline).foregroundStyle(PantherStyle.pale)
                    Text("Selecciona una key para restablecer su dispositivo.").font(.caption)
                }
            }
            sectionHeader("KEYS NORMALES", subtitle: "\(normalKeys.count) fuera de paquetes")
            NeonPanel {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Button("Seleccionar todas") { selectedKeys.formUnion(normalKeys.map { $0.id }) }
                        Button("Quitar selección") { selectedKeys.subtract(normalKeys.map { $0.id }) }
                    }
                    .font(.caption)
                    let normalSelected = selectedKeys.intersection(Set(normalKeys.map { $0.id }))
                    Button("Eliminar seleccionadas (\(normalSelected.count))", role: .destructive) {
                        selectForDeletion(normalSelected)
                    }
                    .disabled(normalSelected.isEmpty || api.busy)
                }
            }
            ForEach(normalKeys) { key in selectableKeyRow(key) }
            if normalKeys.isEmpty { emptyNotice("No hay keys normales. Las keys de paquetes están dentro de cada paquete.") }
        }
        .alert("¿Eliminar definitivamente las keys seleccionadas?", isPresented: $confirmSelectedDeletion) {
            Button("Cancelar", role: .cancel) { pendingDeletionIDs.removeAll() }
            Button("Eliminar", role: .destructive) {
                let ids = pendingDeletionIDs
                pendingDeletionIDs.removeAll()
                Task {
                    await api.deleteSelected(ids)
                    selectedKeys.subtract(ids)
                }
            }
        } message: {
            Text("Solo se eliminarán las \(pendingDeletionIDs.count) keys seleccionadas. Esta acción no se puede deshacer.")
        }
    }

    private var patchesContent: some View {
        VStack(spacing: 14) {
            sectionHeader("ADMINISTRAR PATCHES", subtitle: "Selecciona PACK, PJ o ARM para publicar archivos .3105")
            HStack(spacing: 8) {
                ForEach(patchTabs, id: \.self) { section in
                    Button {
                        patchTab = section
                        category = section
                    } label: {
                        Text(section)
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 13)
                            .background(patchTab == section ? PantherStyle.blue.opacity(0.43) : PantherStyle.panel, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(PantherStyle.blue, lineWidth: patchTab == section ? 2 : 1))
                    }
                    .buttonStyle(.plain)
                }
            }
            NeonPanel {
                VStack(alignment: .leading, spacing: 12) {
                    Text("SUBIR NUEVO PATCH").font(.headline)
                    TextField("Nombre personalizado del patch", text: $patchName).pantherInput()
                    Text("Destino en Panther iOS: \(category)")
                        .font(.subheadline.bold())
                        .foregroundStyle(PantherStyle.blue)
                    Text("Los nuevos patches se publicarán en esta sección.")
                        .font(.caption)
                        .foregroundStyle(PantherStyle.pale)
                    NeonButton(title: "SELECCIONAR ARCHIVO .3105", symbol: "folder.fill") {
                        replacePatch = nil; importing = true
                    }
                    if let file = pendingPatchFile {
                        Text("Archivo seleccionado").font(.caption)
                        NeonButton(title: "SUBIR PATCH", symbol: "square.and.arrow.up.fill") {
                            let name = patchName.trimmingCharacters(in: .whitespacesAndNewlines)
                            let selectedCategory = category
                            pendingPatchFile = nil
                            Task { await api.upload(file, name: name, category: selectedCategory) }
                        }.disabled(api.busy || patchName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || patchName.count > 120)
                        Button("Cancelar archivo", role: .cancel) {
                            try? FileManager.default.removeItem(at: file)
                            pendingPatchFile = nil
                        }
                    }
                }
            }
            if showVersions { emptyNotice("Cada patch muestra su versión actual. Usa Reemplazar para publicar una versión nueva.") }
            ForEach(selectedPatches) { patch in
                NeonPanel {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(patch.name).font(.headline)
                        Text("\(patch.category) · Versión \(patch.version)").font(.caption).foregroundStyle(PantherStyle.pale)
                        Button("Reemplazar archivo") { replacePatch = patch; importing = true }
                        HStack(spacing: 8) {
                            Button("Enviar a todos") { Task { await api.all(patch, remove: false) } }
                            Spacer()
                            Button("Quitar a todos", role: .destructive) { Task { await api.all(patch, remove: true) } }
                        }
                        .font(.system(size: 12, weight: .bold))
                        HStack(spacing: 12) {
                            Button("Enviar por key") { patchForKey = patch }
                                .foregroundStyle(PantherStyle.blue)
                            Spacer()
                            Button("Eliminar patch", role: .destructive) { patchToDelete = patch }
                                .foregroundStyle(.red)
                        }
                        .font(.system(size: 13, weight: .bold))
                    }
                }
            }
            if selectedPatches.isEmpty { emptyNotice("No hay patches en \(patchTab). Sube tu primer archivo .3105 aquí.") }
            Text("Para enviar a una sola key, entra en Keys y selecciona esa key.")
                .font(.caption).foregroundStyle(PantherStyle.pale)
        }
    }

    private var activityContent: some View {
        VStack(spacing: 14) {
            sectionHeader("ACTIVIDAD", subtitle: "Resumen del sistema")
            NeonPanel {
                VStack(alignment: .leading, spacing: 12) {
                    Label("Estado de conexión", systemImage: "network")
                    Text(api.message).font(.subheadline).foregroundStyle(PantherStyle.pale)
                    Divider()
                    Text("Keys: \(api.keys.count)  ·  Patches: \(api.patches.count)")
                    Text("El historial detallado requiere un endpoint de auditoría en el servidor.")
                        .font(.caption).foregroundStyle(PantherStyle.pale)
                }
            }
        }
    }

    private var settingsContent: some View {
        VStack(spacing: 14) {
            sectionHeader("AJUSTES", subtitle: "Conexión segura del servidor")
            connectionPanel
            statusPanel
            NeonPanel {
                Text("Esta aplicación utiliza una API independiente. No está conectada a Lovable.")
                    .font(.subheadline)
                    .foregroundStyle(PantherStyle.pale)
            }
        }
    }

    private func sectionHeader(_ title: String, subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.system(size: 22, weight: .black))
            Text(subtitle).font(.caption).foregroundStyle(PantherStyle.pale)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.vertical, 9)
    }

    private func emptyNotice(_ text: String) -> some View {
        Text(text)
            .font(.subheadline)
            .foregroundStyle(PantherStyle.pale)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 14))
    }

    private var resellerContent: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            sectionHeader("REVENDEDORES", subtitle: "Cuentas, saldo, precios y permisos")
            NeonPanel {
                VStack(alignment: .leading, spacing: 10) {
                    Label("CREAR CUENTA", systemImage: "person.badge.plus").font(.headline)
                    TextField("Usuario del revendedor", text: $resellerUsername)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().pantherInput()
                    SecureField("Contraseña (mínimo 12 caracteres)", text: $resellerPassword)
                        .pantherInput()
                    NeonButton(title: "CREAR REVENDEDOR", symbol: "plus.circle.fill") {
                        let username = resellerUsername.trimmingCharacters(in: .whitespacesAndNewlines)
                        let password = resellerPassword
                        Task {
                            await api.createReseller(username: username, password: password)
                            resellerPassword = ""
                        }
                    }
                    .disabled(resellerUsername.count < 3 || resellerPassword.count < 12 || api.token.isEmpty)
                }
            }
            NeonPanel {
                VStack(alignment: .leading, spacing: 12) {
                    Label("PRECIOS EN CRÉDITOS", systemImage: "creditcard.fill").font(.headline)
                    ForEach([1,5,30], id: \.self) { days in
                        HStack {
                            Text("\(days) día\(days == 1 ? "" : "s")").frame(width: 88, alignment: .leading)
                            TextField("Créditos", text: Binding(get: { resellerPrices[days] ?? "" }, set: { resellerPrices[days] = $0 }))
                                .keyboardType(.numberPad).pantherInput()
                            Button("Guardar") {
                                if let price = Int(resellerPrices[days] ?? ""), price > 0 {
                                    Task { await api.setResellerPrice(days: days, credits: price) }
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    Text("Los precios iniciales mostrados son ejemplos. Guarda los valores deseados.")
                        .font(.caption).foregroundStyle(PantherStyle.pale)
                }
            }
            HStack {
                Text("CUENTAS (\(api.resellers.count))").font(.headline)
                Spacer()
                Button("Actualizar") { Task { await api.loadResellers() } }
            }
            ForEach(api.resellers) { reseller in
                NeonPanel {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            VStack(alignment: .leading) {
                                Text(reseller.username).font(.headline)
                                Text(reseller.enabled ? "ACTIVO" : "SUSPENDIDO")
                                    .font(.caption).foregroundStyle(reseller.enabled ? .green : .orange)
                            }
                            Spacer()
                            Text("\(reseller.balance) créditos").bold()
                        }
                        HStack {
                            TextField("Cantidad (+ o -)", text: Binding(get: { resellerDelta[reseller.id] ?? "" }, set: { resellerDelta[reseller.id] = $0 }))
                                .keyboardType(.numbersAndPunctuation).pantherInput()
                            Button("Aplicar saldo") {
                                if let amount = Int(resellerDelta[reseller.id] ?? ""), amount != 0 {
                                    Task { await api.adjustReseller(reseller.id, delta: amount); resellerDelta[reseller.id] = "" }
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        NavigationLink {
                            ResellerKeysView(api: api, account: reseller)
                        } label: {
                            Label("Ver y administrar keys", systemImage: "key.fill")
                        }
                        ResellerPatchPanel(api: api, reseller: reseller)
                        Button(reseller.enabled ? "Suspender cuenta" : "Activar cuenta") {
                            Task { await api.setResellerEnabled(reseller.id, enabled: !reseller.enabled) }
                        }
                        .foregroundStyle(reseller.enabled ? .orange : .green)
                    }
                }
            }
            if api.resellers.isEmpty { emptyNotice("Pulsa Actualizar para cargar los revendedores.") }
            Text(api.message).font(.caption).foregroundStyle(PantherStyle.pale)
        }
        .task { if !api.server.isEmpty && !api.token.isEmpty { await api.loadResellers() } }
    }

    private var tabBar: some View {
        HStack(spacing: 0) {
            ForEach(AdminTab.allCases, id: \.self) { item in
                Button { tab = item } label: {
                    VStack(spacing: 5) {
                        Image(systemName: item.symbol).font(.system(size: 20))
                        Text(item.rawValue).font(.system(size: 10, weight: .semibold))
                    }
                    .foregroundStyle(tab == item ? .white : PantherStyle.pale)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(tab == item ? PantherStyle.blue.opacity(0.32) : .clear, in: RoundedRectangle(cornerRadius: 13))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 10)
        .padding(.top, 7)
        .padding(.bottom, 3)
        .background(PantherStyle.bg)
        .overlay(alignment: .top) { Rectangle().fill(PantherStyle.blue).frame(height: 1) }
    }
}

private struct PantherInput: ViewModifier {
    func body(content: Content) -> some View {
        content
            .font(.system(size: 14))
            .padding(12)
            .background(Color(red: 0.015, green: 0.09, blue: 0.18), in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(PantherStyle.blue.opacity(0.45)))
    }
}
private extension View {
    func pantherInput() -> some View { modifier(PantherInput()) }
}

private struct KeyCountdown: View {
    let expiresAt: String?
    let permanent: Bool
    let pending: Bool
    let pendingSeconds: Int?
    private func expiry() -> Date? {
        guard let expiresAt else { return nil }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: expiresAt) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: expiresAt)
    }
    private func remaining(_ date: Date) -> String {
        guard let expiry = expiry() else { return "Fecha no disponible" }
        let seconds = max(0, Int(expiry.timeIntervalSince(date)))
        if seconds == 0 { return "Vencida" }
        return "\(seconds / 86400)d \(seconds % 86400 / 3600)h \(seconds % 3600 / 60)m \(seconds % 60)s"
    }
    var body: some View {
        if pending { Text("Pendiente de activación · \(pendingSeconds.map { "\($0 / 86400)d \($0 % 86400 / 3600)h \($0 % 3600 / 60)m \($0 % 60)s" } ?? "Sin iniciar")") }
        else if permanent { Text("Permanente") }
        else {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                Text(remaining(context.date)).monospacedDigit()
            }
        }
    }
}

struct KeyDetail: View {
    @ObservedObject var api: AdminAPI
    let key: AdminKey
    @State private var days = 30
    @State private var hours = 0
    @State private var minutes = 0
    @State private var assigned: [AdminPatch] = []
    @State private var confirmDelete = false
    @State private var ownerName = ""
    @State private var nameSaved = false
    var body: some View {
        Form {
            Section("Nombre del propietario") {
                TextField("Ej: Juan Pérez", text: $ownerName)
                    .textInputAutocapitalization(.words)
                    .autocorrectionDisabled()
                Button("Guardar nombre") {
                    KeyOwnerNames.save(ownerName, for: key)
                    nameSaved = true
                }
                if nameSaved { Text("Nombre guardado en este dispositivo").font(.caption).foregroundStyle(.green) }
                Text("Puedes cambiarlo cuando quieras. No modifica el código ni la duración de la key.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Key") {
                Text(key.code).textSelection(.enabled)
                KeyCountdown(expiresAt: key.expires_at, permanent: key.permanent, pending: key.pending_activation == true, pendingSeconds: key.pending_seconds)
                Text(key.device_bound ? "Dispositivo vinculado" : "Sin dispositivo")
                if key.device_bound {
                    LabeledContent("Nombre", value: key.device_name ?? "No disponible")
                    LabeledContent("Modelo", value: key.device_model ?? "No disponible")
                    LabeledContent("iOS", value: key.ios_version ?? "No disponible")
                }
            }
            Section("Cambiar duración") {
                Stepper("Días: \(days)", value: $days, in: 0...36500)
                Stepper("Horas: \(hours)", value: $hours, in: 0...23)
                Stepper("Minutos: \(minutes)", value: $minutes, in: 0...59)
                Text("Duración: \(days)d \(hours)h \(minutes)m")
                    .font(.caption)
                Button("Fijar desde ahora") { Task { await api.update(key, action: "set_days", days: days, hours: hours, minutes: minutes) } }
                Button("Agregar tiempo") { Task { await api.update(key, action: "extend", days: days, hours: hours, minutes: minutes) } }
                Button("Quitar tiempo") { Task { await api.update(key, action: "reduce", days: days, hours: hours, minutes: minutes) } }
                Button("Hacer permanente") { Task { await api.update(key, action: "permanent") } }
            }
            Section("Administración") {
                Button(key.revoked ? "Restaurar key" : "Revocar key") { Task { await api.update(key, action: key.revoked ? "restore" : "revoke") } }
                Button("Restablecer dispositivo") { Task { await api.update(key, action: "reset_device") } }
                Button("Eliminar key", role: .destructive) { confirmDelete = true }
            }
            Section("Patches de esta key") {
                Button("Actualizar asignaciones") { Task { assigned = await api.assignments(key) } }
                ForEach(api.patches) { patch in
                    HStack {
                        Text(patch.name)
                        Spacer()
                        let has = assigned.contains(where: { $0.id == patch.id })
                        Button(has ? "Quitar" : "Enviar") {
                            Task {
                                if has { await api.unassign(patch, key: key) }
                                else { await api.assign(patch, key: key) }
                                assigned = await api.assignments(key)
                            }
                        }
                        .buttonStyle(.bordered)
                    }
                }
            }
        }
        .scrollContentBackground(.hidden)
        .background(PantherStyle.bg)
        .navigationTitle("Administrar key")
        .toolbar(.visible, for: .navigationBar)
        .task {
            ownerName = KeyOwnerNames.name(for: key)
            assigned = await api.assignments(key)
        }
        .confirmationDialog("¿Eliminar definitivamente esta key?", isPresented: $confirmDelete) {
            Button("Eliminar", role: .destructive) { Task { await api.delete(key) } }
        }
    }
}


// Selector individual: consulta las asignaciones existentes y permite enviar o quitar el patch por key.
private struct PatchKeyPicker: View {
    @ObservedObject var api: AdminAPI
    let patch: AdminPatch
    @Environment(\.dismiss) private var dismiss
    @State private var assignedIDs: Set<String> = []
    @State private var loading = true
    @State private var workingKey: String?

    var body: some View {
        NavigationStack {
            List {
                Section("Patch: \(patch.name)") {
                    Text("Selecciona la key que recibirá el patch. Las demás no se modifican.")
                        .font(.caption)
                }
                ForEach(api.keys) { key in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key.code).font(.system(.subheadline, design: .monospaced))
                            Text(key.label).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if workingKey == key.id { ProgressView() }
                        else {
                            Button(assignedIDs.contains(key.id) ? "Quitar" : "Enviar") {
                                Task {
                                    workingKey = key.id
                                    if assignedIDs.contains(key.id) {
                                        await api.unassign(patch, key: key)
                                    } else {
                                        await api.assign(patch, key: key)
                                    }
                                    let current = await api.assignments(key)
                                    if current.contains(where: { $0.id == patch.id }) { assignedIDs.insert(key.id) }
                                    else { assignedIDs.remove(key.id) }
                                    workingKey = nil
                                }
                            }
                            .buttonStyle(.bordered)
                            .disabled(loading)
                        }
                    }
                }
            }
            .navigationTitle("Enviar por key")
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Listo") { dismiss() } } }
            .task {
                loading = true
                for key in api.keys {
                    let current = await api.assignments(key)
                    if current.contains(where: { $0.id == patch.id }) { assignedIDs.insert(key.id) }
                }
                loading = false
            }
        }
        .preferredColorScheme(.dark)
    }
}


private struct ResellerKeysView: View {
    @ObservedObject var api: AdminAPI
    let account: ResellerAccount
    @State private var selected: Set<String> = []
    @State private var confirm = false
    @State private var working = false
    private var owned: [AdminKey] { api.keys.filter { $0.owner_reseller_id == account.id } }
    var body: some View {
        List {
            Section("Keys de \(account.username)") {
                Text("\(owned.count) keys")
                Button("Actualizar") { Task { await api.reload() } }
                Button("Copiar todas") { UIPasteboard.general.string = owned.map(\.code).joined(separator: "\n") }.disabled(owned.isEmpty)
                Button("Seleccionar todas") { selected = Set(owned.map(\.id)) }
                Button("Seleccionar vencidas") { selected = Set(owned.filter { $0.isExpired }.map(\.id)) }
                Button("Quitar selección") { selected.removeAll() }
                Button("Eliminar seleccionadas (\(selected.count))", role: .destructive) { confirm = true }.disabled(selected.isEmpty || working)
                Text(api.message).font(.caption)
            }
            ForEach(owned) { key in
                HStack {
                    Button { if selected.contains(key.id) { selected.remove(key.id) } else { selected.insert(key.id) } } label: {
                        Image(systemName: selected.contains(key.id) ? "checkmark.square.fill" : "square")
                    }.buttonStyle(.borderless)
                    NavigationLink { KeyDetail(api: api, key: key) } label: {
                        VStack(alignment: .leading) {
                            Text(key.code).font(.system(.body, design: .monospaced))
                            Text(key.revoked ? "Revocada" : key.pending_activation == true ? "Sin activar" : key.isExpired ? "Vencida" : "Activa").font(.caption)
                            KeyCountdown(expiresAt: key.expires_at, permanent: key.permanent, pending: key.pending_activation == true, pendingSeconds: key.pending_seconds).font(.caption)
                        }
                    }
                }
            }
        }
        .navigationTitle(account.username)
        .task { await api.reload() }
        .alert("¿Eliminar las keys seleccionadas?", isPresented: $confirm) {
            Button("Cancelar", role: .cancel) {}
            Button("Eliminar", role: .destructive) {
                let ids = selected
                working = true
                Task {
                    defer { working = false }
                    do {
                        let fresh = try JSONDecoder().decode([AdminKey].self, from: await api.send("/admin/keys"))
                        var removed = 0
                        var failed = 0
                        for key in fresh where key.owner_reseller_id == account.id && ids.contains(key.id) {
                            do { _ = try await api.send("/admin/keys/\(key.id)", method: "DELETE"); removed += 1; selected.remove(key.id) }
                            catch { failed += 1 }
                        }
                        await api.reload()
                        api.message = "Eliminadas: \(removed). Errores: \(failed)."
                    } catch { api.message = error.localizedDescription }
                }
            }
        } message: { Text("Solo se eliminarán keys de esta cuenta. No se puede deshacer.") }
    }
}


private struct AdminGalleryItem: Decodable, Identifiable {
    let id: String
    let edition: String
    let title: String
    let mime: String
}

private struct AdminGalleryView: View {
    @ObservedObject var api: AdminAPI
    @Environment(\.dismiss) private var dismiss
    @State private var edition = "ff"
    @State private var title = ""
    @State private var photo: PhotosPickerItem?
    @State private var items: [AdminGalleryItem] = []
    @State private var busy = false
    @State private var message = ""
    @State private var pendingDelete: AdminGalleryItem?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Button { dismiss() } label: { Label("Volver", systemImage: "chevron.left") }
                Text("RECURSOS").font(.largeTitle.bold())
                Picker("Versión", selection: $edition) {
                    Text("Free Fire").tag("ff")
                    Text("Free Fire MAX").tag("ff_max")
                }.pickerStyle(.segmented).disabled(busy)
                TextField("Nombre de la imagen", text: $title).textFieldStyle(.roundedBorder)
                PhotosPicker(selection: $photo, matching: .images) {
                    Label(photo == nil ? "Seleccionar imagen" : "Imagen seleccionada", systemImage: "photo")
                }.disabled(busy)
                Button("Publicar imagen") { Task { await publish() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || photo == nil || title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("Actualizar catálogo") { Task { await reload() } }.disabled(busy)
                if busy { ProgressView() }
                Text(message).font(.caption)
                ForEach(items.filter { $0.edition == edition }) { item in
                    HStack {
                        Image(systemName: "photo")
                        Text(item.title)
                        Spacer()
                        Button(role: .destructive) { pendingDelete = item } label: { Image(systemName: "trash") }
                            .disabled(busy)
                    }.padding(12).background(PantherStyle.panel, in: RoundedRectangle(cornerRadius: 12))
                }
            }.padding()
        }
        .background(PantherStyle.bg)
        .task(id: edition) { await reload() }
        .alert("Eliminar imagen", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })) {
            Button("Cancelar", role: .cancel) { pendingDelete = nil }
            Button("Eliminar", role: .destructive) {
                if let item = pendingDelete { Task { await remove(item) } }
                pendingDelete = nil
            }
        } message: { Text("Se retirará del catálogo seleccionado.") }
    }
    @MainActor private func reload() async {
        let selected = edition
        do {
            let data = try await api.send("/admin/resources?edition=\(selected)")
            let result = try JSONDecoder().decode([AdminGalleryItem].self, from: data)
            if edition == selected { items = result; message = "\(result.count) imágenes" }
        } catch { if edition == selected { items = []; message = error.localizedDescription } }
    }
    @MainActor private func publish() async {
        guard !busy, let photo else { return }
        busy = true
        defer { busy = false }
        do {
            guard let raw = try await photo.loadTransferable(type: Data.self),
                  let image = UIImage(data: raw),
                  let data = image.jpegData(compressionQuality: 0.85),
                  data.count <= 5 * 1024 * 1024 else {
                message = "Selecciona una imagen válida de hasta 5 MB."; return
            }
            try await api.galleryUpload(edition: edition, title: title.trimmingCharacters(in: .whitespacesAndNewlines), image: data)
            self.photo = nil
            title = ""
            await reload()
        } catch { message = error.localizedDescription }
    }
    @MainActor private func remove(_ item: AdminGalleryItem) async {
        busy = true
        defer { busy = false }
        do {
            _ = try await api.send("/admin/resources/\(item.id)", method: "DELETE")
            await reload()
        } catch { message = error.localizedDescription }
    }
}

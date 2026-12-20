import SwiftUI

/// A credential on the home screen, drawn like the other cards. Tapping opens its details,
/// or toggles selection when `isSelected` is non-nil.
struct CredentialCardView: View {
    let appearance: CardAppearance
    let credential: StoredCredential
    var isSelected: Bool? = nil
    let onOpen: () -> Void
    @Environment(\.isPageSwiping) private var isPageSwiping
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @State private var loadedPictures: [String: UIImage]? = nil

    private let cornerRadius: CGFloat = 18

    private var hasIssuerBackground: Bool {
        credential.credentialDisplay?.backgroundColor != nil ||
            credential.credentialDisplay?.backgroundImageData != nil
    }

    private var foreground: Color {
        CredentialArtworkColors.foreground(for: credential, fallback: appearance.foreground)
    }

    var body: some View {
        Button { if !isPageSwiping { onOpen() } } label: {
            HStack(alignment: .top, spacing: 12) {
                if let isSelected {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isSelected ? foreground : foreground.opacity(0.6))
                        .padding(.top, 2)
                        .accessibilityHidden(true)
                }
                // No kind badge or heading: the card itself reads as a credential.
                VStack(alignment: .leading, spacing: 4) {
                    Text((credential.credentialDisplay?.nameDirection ?? .auto).isolate(credential.credentialName))
                        .font(.headline)
                    Text(credential.issuer.walletHost)
                        .font(.subheadline)
                    if let summary = credential.summary {
                        Text(summary)
                            .font(.subheadline)
                    }
                    issuerStatus
                    expiry
                }
                Spacer(minLength: 8)
                VStack(alignment: .trailing, spacing: 8) {
                    if let variant = credential.credentialDisplay?.selectedSVGVariant(
                        colorScheme: colorScheme == .dark ? "dark" : "light",
                        contrast: colorSchemeContrast == .increased ? "high" : "normal") {
                        SVGArtworkView(data: variant.data, fit: .contain)
                            .frame(width: variant.orientation == "portrait" ? 34 : 72, height: 48)
                            .background(.white)
                            .clipShape(.rect(cornerRadius: 6))
                            .accessibilityHidden(true)
                    } else if let picture = credential.primaryPictureImage(
                        in: loadedPictures ?? credential.cachedPictureImagesByClaimName ?? [:]) {
                        Image(uiImage: picture)
                            .resizable()
                            .scaledToFill()
                            .frame(width: 44, height: 56)
                            .clipShape(.rect(cornerRadius: 8))
                            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(foreground.opacity(0.25)))
                            .accessibilityHidden(true)
                    } else {
                        CredentialArtworkLogo(credential: credential, size: 44)
                    }
                    if isSelected == nil {
                        Image(systemName: "chevron.right")
                            .font(.footnote.weight(.semibold))
                            .opacity(0.8)
                            .accessibilityHidden(true)
                    }
                }
            }
            .multilineTextAlignment(.leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .task(id: credential.pictureCacheKeyString) {
            if let cached = credential.cachedPictureImagesByClaimName {
                loadedPictures = cached
            } else {
                loadedPictures = await credential.loadPictureImagesByClaimName()
            }
        }
        .foregroundStyle(foreground)
        .clipShape(.rect(cornerRadius: cornerRadius))
        .background {
            let shape = RoundedRectangle(cornerRadius: cornerRadius)
            if hasIssuerBackground {
                CredentialArtworkBackground(
                    credential: credential, fallbackTop: appearance.top, fallbackBottom: appearance.bottom)
                    .clipShape(shape)
                    .overlay(shape.strokeBorder(foreground.opacity(0.15)))
                    .shadow(color: .black.opacity(0.12), radius: 8, y: 4)
            } else if let opacity = appearance.glassOpacity {
                GlassCardFace(shape: shape, tint: appearance.top, opacity: opacity)
            } else {
                shape
                    .fill(LinearGradient(colors: [appearance.top, appearance.bottom], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .strokeBorder(appearance.foreground.opacity(0.15))
                    .shadow(color: .black.opacity(0.12), radius: 8, y: 4)
            }
        }
        .overlay {
            if isSelected == true {
                RoundedRectangle(cornerRadius: cornerRadius)
                    .strokeBorder(foreground.opacity(0.85), lineWidth: 2)
            }
        }
        .contentShape(.contextMenuPreview, .rect(cornerRadius: cornerRadius))
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected == true ? .isSelected : [])
        .accessibilityHint(
            isSelected == nil
                ? Text("Double-tap to show the credential.")
                : Text("Double-tap to select or deselect.")
        )
    }

    private var issuerStatus: some View {
        CredentialStatusLabel(status: credential.statusCheck?.value)
            .font(.footnote.weight(.semibold))
            .foregroundStyle(hasIssuerBackground ? foreground : appearance.warning)
    }

    @ViewBuilder
    private var expiry: some View {
        if let expiresAt = credential.expiresAt {
            if credential.isExpired {
                Label("Expired", systemImage: "exclamationmark.circle.fill")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(hasIssuerBackground ? foreground : appearance.warning)
            } else {
                Text("Expires \(expiresAt, format: .dateTime.year().month().day())")
                    .font(.footnote)
                    .opacity(0.85)
            }
        }
    }
}

/// The credentials at the top of the home list. Draws nothing without credentials.
struct HomeCredentialsSection: View {
    @Environment(WalletModel.self) private var wallet
    @Environment(WallpaperStore.self) private var wallpaper
    @Environment(\.colorScheme) private var colorScheme
    let search: String

    @State private var isSelecting = false
    @State private var selectedIDs: Set<UUID> = []
    @State private var isConfirmingBulkRemoval = false

    private var visible: [StoredCredential] {
        wallet.credentials.filter { $0.matches(search: search) }
    }

    private var visibleIDs: Set<UUID> {
        Set(visible.map(\.id))
    }

    private var allVisibleSelected: Bool {
        !visible.isEmpty && visibleIDs.isSubset(of: selectedIDs)
    }

    private var hasWalletError: Binding<Bool> {
        Binding(get: { wallet.lastError != nil }, set: { if !$0 { wallet.lastError = nil } })
    }

    var body: some View {
        if !visible.isEmpty {
            let appearance = CardAppearance(
                base: CardColor.presets[5],
                glass: wallpaper.cardGlass(in: wallpaper.colorScheme ?? colorScheme)
            )
            LazyVStack(spacing: 12) {
                if isSelecting || visible.count > 1 {
                    selectionBar
                }
                ForEach(visible) { credential in
                    CredentialCardView(
                        appearance: appearance,
                        credential: credential,
                        isSelected: isSelecting ? selectedIDs.contains(credential.id) : nil
                    ) {
                        if isSelecting {
                            toggleSelection(credential.id)
                        } else {
                            wallet.detail = credential
                        }
                    }
                    .contextMenu {
                        if !isSelecting {
                            Button("Select Credentials", systemImage: "checkmark.circle") {
                                isSelecting = true
                                selectedIDs = [credential.id]
                            }
                        }
                    }
                }
            }
            .padding(.bottom, 4)
            .onChange(of: wallet.credentials.map(\.id)) { _, ids in
                let remaining = Set(ids)
                selectedIDs.formIntersection(remaining)
                if remaining.isEmpty {
                    isSelecting = false
                }
            }
            .onChange(of: search) { _, _ in
                selectedIDs.formIntersection(visibleIDs)
            }
            .confirmationDialog(
                selectedIDs.count == 1
                    ? String(localized: "Remove 1 Credential?")
                    : String(localized: "Remove \(selectedIDs.count) Credentials?"),
                isPresented: $isConfirmingBulkRemoval,
                titleVisibility: .visible
            ) {
                Button(
                    selectedIDs.count == 1
                        ? String(localized: "Remove 1 Credential")
                        : String(localized: "Remove \(selectedIDs.count) Credentials"),
                    role: .destructive
                ) {
                    let failed = wallet.remove(ids: selectedIDs)
                    selectedIDs = failed
                    if failed.isEmpty {
                        isSelecting = false
                    }
                }
            } message: {
                if wallet.deletesSecondFactorKey(removing: selectedIDs) {
                    Text("At least one selected credential’s key is your second factor in the admin console. Once deleted, you cannot approve important operations with Keyring until you register a new one. This cannot be undone.")
                } else if wallet.deletesAnyKey(removing: selectedIDs) {
                    Text("The device keys for the selected credentials will be deleted, so they can no longer be presented. Also revoke them with their issuers. This cannot be undone.")
                } else {
                    Text("Other credentials on this iPhone use the same keys, so the keys stay. Also revoke these credentials with their issuers.")
                }
            }
            .alert("Something went wrong", isPresented: hasWalletError) {
                Button("OK") { wallet.lastError = nil }
            } message: {
                Text(wallet.lastError ?? "")
            }
        }
    }

    private var selectionBar: some View {
        HStack(spacing: 8) {
            if isSelecting {
                Button(allVisibleSelected ? "Deselect All" : "Select All") {
                    if allVisibleSelected {
                        selectedIDs.subtract(visibleIDs)
                    } else {
                        selectedIDs.formUnion(visibleIDs)
                    }
                }
                .font(.subheadline.weight(.medium))
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer(minLength: 4)

                Button("Remove (\(selectedIDs.count))", systemImage: "trash", role: .destructive) {
                    isConfirmingBulkRemoval = true
                }
                .font(.subheadline.weight(.semibold))
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(selectedIDs.isEmpty)

                Button("Done") {
                    isSelecting = false
                    selectedIDs.removeAll()
                }
                .font(.subheadline.weight(.semibold))
                .buttonStyle(.bordered)
                .controlSize(.small)
            } else {
                Spacer()
                Button("Select", systemImage: "checkmark.circle") {
                    isSelecting = true
                    selectedIDs.removeAll()
                }
                .font(.subheadline.weight(.medium))
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
    }

    private func toggleSelection(_ id: UUID) {
        if selectedIDs.contains(id) {
            selectedIDs.remove(id)
        } else {
            selectedIDs.insert(id)
        }
    }
}

#if DEBUG
#Preview {
    HomeCredentialsSection(search: "")
        .padding()
        .environment(WalletModel.preview(credentials: [.previewSample, .previewExpired]))
        .environment(WallpaperStore())
}
#endif

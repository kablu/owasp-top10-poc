package com.security.poc.webauthn;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * In-memory {@link CredentialRepository} for the passkey demo. A real relying party keeps
 * this in a database. Nothing here is a secret: a WebAuthn credential is the user's PUBLIC
 * key plus a signature counter. The private key never leaves the authenticator (the spec's
 * core guarantee), so the server has nothing secret to store.
 */
public class InMemoryCredentialStore implements CredentialRepository {

    /** One stored passkey: the public key the server verifies signatures with. */
    record StoredCredential(String username, ByteArray userHandle, ByteArray credentialId,
                            RegisteredCredential credential, long signatureCount, String createdAt) {}

    private final Map<String, ByteArray> userHandleByName = new ConcurrentHashMap<>();
    private final Map<ByteArray, String> nameByUserHandle = new ConcurrentHashMap<>();
    private final List<StoredCredential> credentials = new CopyOnWriteArrayList<>();

    ByteArray userHandleFor(String username) {
        return userHandleByName.computeIfAbsent(username, name -> {
            ByteArray handle = RandomBytes.generate(32);
            nameByUserHandle.put(handle, name);
            return handle;
        });
    }

    void store(StoredCredential stored) {
        credentials.add(stored);
    }

    void updateSignatureCount(ByteArray credentialId, long newCount) {
        for (int i = 0; i < credentials.size(); i++) {
            StoredCredential c = credentials.get(i);
            if (c.credentialId().equals(credentialId)) {
                credentials.set(i, new StoredCredential(c.username(), c.userHandle(), c.credentialId(),
                        c.credential().toBuilder().signatureCount(newCount).build(), newCount, c.createdAt()));
                return;
            }
        }
    }

    List<StoredCredential> forUsername(String username) {
        return credentials.stream().filter(c -> c.username().equals(username)).collect(Collectors.toList());
    }

    void clear() {
        userHandleByName.clear();
        nameByUserHandle.clear();
        credentials.clear();
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return credentials.stream().filter(c -> c.username().equals(username))
                .map(c -> PublicKeyCredentialDescriptor.builder().id(c.credentialId()).build())
                .collect(Collectors.toCollection(HashSet::new));
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return Optional.ofNullable(userHandleByName.get(username));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return Optional.ofNullable(nameByUserHandle.get(userHandle));
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return credentials.stream()
                .filter(c -> c.credentialId().equals(credentialId) && c.userHandle().equals(userHandle))
                .map(StoredCredential::credential).findFirst();
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return credentials.stream().filter(c -> c.credentialId().equals(credentialId))
                .map(StoredCredential::credential).collect(Collectors.toCollection(HashSet::new));
    }
}

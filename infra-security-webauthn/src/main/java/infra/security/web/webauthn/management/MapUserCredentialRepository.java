/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web.webauthn.management;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import infra.util.Assert;
import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.CredentialRecord;

/**
 * A {@link Map} based implementation of {@link UserCredentialRepository}.
 *
 * @author Rob Winch
 */
public class MapUserCredentialRepository implements UserCredentialRepository {

  private final Map<Bytes, CredentialRecord> credentialIdToUserCredential = new HashMap<>();

  private final Map<Bytes, Set<Bytes>> userEntityIdToUserCredentialIds = new HashMap<>();

  @Override
  public void delete(Bytes credentialId) {
    Assert.notNull(credentialId, "credentialId is required");
    CredentialRecord credentialRecord = this.credentialIdToUserCredential.remove(credentialId);
    if (credentialRecord != null) {
      Set<Bytes> credentialIds = this.userEntityIdToUserCredentialIds.get(credentialRecord.getUserEntityUserId());
      if (credentialIds != null) {
        credentialIds.remove(credentialId);
      }
    }
  }

  @Override
  public void save(CredentialRecord credentialRecord) {
    Assert.notNull(credentialRecord, "credentialRecord is required");
    this.credentialIdToUserCredential.put(credentialRecord.getCredentialId(), credentialRecord);
    this.userEntityIdToUserCredentialIds
            .computeIfAbsent(credentialRecord.getUserEntityUserId(), (id) -> new HashSet<>())
            .add(credentialRecord.getCredentialId());
  }

  @Override
  public @Nullable CredentialRecord findByCredentialId(Bytes credentialId) {
    Assert.notNull(credentialId, "credentialId is required");
    return this.credentialIdToUserCredential.get(credentialId);
  }

  @Override
  public List<CredentialRecord> findByUserId(Bytes userId) {
    Assert.notNull(userId, "userId is required");
    Set<Bytes> credentialIds = this.userEntityIdToUserCredentialIds.getOrDefault(userId, Collections.emptySet());
    return credentialIds.stream().map(this::findByCredentialId).collect(Collectors.toUnmodifiableList());
  }

}

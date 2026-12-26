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

import java.util.HashMap;
import java.util.Map;

import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import infra.util.Assert;
import infra.util.StringUtils;

/**
 * A {@link Map} based implementation of {@link PublicKeyCredentialUserEntityRepository}.
 *
 * @author Rob Winch
 */
public class MapPublicKeyCredentialUserEntityRepository implements PublicKeyCredentialUserEntityRepository {

  private final Map<String, PublicKeyCredentialUserEntity> usernameToUserEntity = new HashMap<>();

  private final Map<Bytes, PublicKeyCredentialUserEntity> idToUserEntity = new HashMap<>();

  @Override
  public @Nullable PublicKeyCredentialUserEntity findById(Bytes id) {
    Assert.notNull(id, "id is required");
    return this.idToUserEntity.get(id);
  }

  @Override
  public @Nullable PublicKeyCredentialUserEntity findByUsername(@Nullable String username) {
    if (StringUtils.hasText(username)) {
      return this.usernameToUserEntity.get(username);
    }
    return null;
  }

  @Override
  public void save(PublicKeyCredentialUserEntity userEntity) {
    Assert.notNull(userEntity, "userEntity is required");
    this.usernameToUserEntity.put(userEntity.getName(), userEntity);
    this.idToUserEntity.put(userEntity.getId(), userEntity);
  }

  @Override
  public void delete(Bytes id) {
    PublicKeyCredentialUserEntity existing = this.idToUserEntity.remove(id);
    if (existing != null) {
      this.usernameToUserEntity.remove(existing.getName());
    }
  }

}

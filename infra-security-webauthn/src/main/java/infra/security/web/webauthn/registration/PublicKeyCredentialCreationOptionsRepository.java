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

package infra.security.web.webauthn.registration;

import org.jspecify.annotations.Nullable;

import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.web.ServerHttpExchange;

/**
 * Saves {@link PublicKeyCredentialCreationOptions} between a request to generate an
 * assertion and the validation of the assertion.
 *
 * @author Rob Winch
 */
public interface PublicKeyCredentialCreationOptionsRepository {

  /**
   * Saves the provided {@link PublicKeyCredentialCreationOptions} or clears an existing
   * {@link PublicKeyCredentialCreationOptions} if {@code options} is null.
   *
   * @param request the {@link ServerHttpExchange}
   * @param options the {@link PublicKeyCredentialCreationOptions} to save or null if an
   * existing {@link PublicKeyCredentialCreationOptions} should be removed.
   */
  void save(ServerHttpExchange request, @Nullable PublicKeyCredentialCreationOptions options);

  /**
   * Gets a saved {@link PublicKeyCredentialCreationOptions} if it exists, otherwise
   * null.
   *
   * @param request the {@link ServerHttpExchange}
   * @return the {@link PublicKeyCredentialCreationOptions} that was saved, otherwise
   * null.
   */
  @Nullable PublicKeyCredentialCreationOptions load(ServerHttpExchange request);

}

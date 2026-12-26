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

package infra.security.saml2.provider.service.web;

import org.jspecify.annotations.Nullable;

import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.web.ServerHttpExchange;

/**
 * A contract for resolving a {@link RelyingPartyRegistration} from the HTTP request
 *
 * @author Josh Cummings
 */
public interface RelyingPartyRegistrationResolver {

  /**
   * Resolve a {@link RelyingPartyRegistration} from the HTTP request, using the
   * {@code relyingPartyRegistrationId}, if it is provided
   *
   * @param request the HTTP request
   * @param relyingPartyRegistrationId the {@link RelyingPartyRegistration} identifier;
   * when {@code null}, may attempt to resolve from the request
   * @return the resolved {@link RelyingPartyRegistration}
   */
  @Nullable RelyingPartyRegistration resolve(ServerHttpExchange request, @Nullable String relyingPartyRegistrationId);

}

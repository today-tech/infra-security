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

package infra.security.saml2.provider.service.web.authentication.logout;

import org.jspecify.annotations.Nullable;

import infra.security.core.Authentication;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.web.ServerHttpExchange;

/**
 * Creates a signed SAML 2.0 Logout Request based on information from the
 * {@link ServerHttpExchange} and current {@link Authentication}.
 *
 * The returned logout request is suitable for sending to the asserting party based on,
 * for example, the location and binding specified in
 * {@link RelyingPartyRegistration#getAssertingPartyMetadata()}.
 *
 * @author Josh Cummings
 * @see RelyingPartyRegistration
 */
public interface Saml2LogoutRequestResolver {

  /**
   * Prepare to create, sign, and serialize a SAML 2.0 Logout Request.
   *
   * By default, includes a {@code NameID} based on the {@link Authentication} instance.
   *
   * @param request the HTTP request
   * @param authentication the current user
   * @return a signed and serialized SAML 2.0 Logout Request
   */
  @Nullable Saml2LogoutRequest resolve(ServerHttpExchange request, Authentication authentication);

}

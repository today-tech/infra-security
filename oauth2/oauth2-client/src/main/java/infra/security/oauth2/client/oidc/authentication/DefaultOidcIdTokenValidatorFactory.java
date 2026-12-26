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

package infra.security.oauth2.client.oidc.authentication;

import java.util.function.Function;

import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.core.OAuth2TokenValidator;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtValidators;

/**
 * @author Joe Grandja
 */
class DefaultOidcIdTokenValidatorFactory implements Function<ClientRegistration, OAuth2TokenValidator<Jwt>> {

  @Override
  public OAuth2TokenValidator<Jwt> apply(ClientRegistration clientRegistration) {
    return JwtValidators.createDefaultWithValidators(new OidcIdTokenValidator(clientRegistration));
  }

}

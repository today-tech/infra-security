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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.authentication.mfawhenwebauthnregistered;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.authorization.EnableMultiFactorAuthentication;
import infra.security.config.annotation.authorization.MultiFactorCondition;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.web.webauthn.management.MapPublicKeyCredentialUserEntityRepository;
import infra.security.web.webauthn.management.MapUserCredentialRepository;
import infra.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import infra.security.web.webauthn.management.UserCredentialRepository;

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
// tag::enable-mfa-webauthn[]
@EnableMultiFactorAuthentication(
	authorities = {
		FactorGrantedAuthority.PASSWORD_AUTHORITY,
		FactorGrantedAuthority.WEBAUTHN_AUTHORITY
	},
	when = MultiFactorCondition.WEBAUTHN_REGISTERED
)
public class WebAuthnConditionConfiguration {

	@Bean
	public PublicKeyCredentialUserEntityRepository userEntityRepository() {
		return new MapPublicKeyCredentialUserEntityRepository();
	}

	@Bean
	public UserCredentialRepository userCredentialRepository() {
		return new MapUserCredentialRepository();
	}

}
// end::enable-mfa-webauthn[]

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

package infra.security.docs.web.oauth2.resourceserver.methodsecurityhasscope;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.config.annotation.authorization.EnableMultiFactorAuthentication;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.oauth2.core.authorization.DefaultOAuth2AuthorizationManagerFactory;
import infra.security.oauth2.core.authorization.OAuth2AuthorizationManagerFactory;

@Configuration
@EnableMethodSecurity
@EnableMultiFactorAuthentication(authorities = { "FACTOR_BEARER", "FACTOR_X509" })
class MethodSecurityHasScopeMfaConfiguration {
	// tag::declare-factory[]
	@Bean
	OAuth2AuthorizationManagerFactory<?> oauth2(AuthorizationManagerFactory<?> authz) {
		return new DefaultOAuth2AuthorizationManagerFactory<>(authz);
	}
	// end::declare-factory[]
}

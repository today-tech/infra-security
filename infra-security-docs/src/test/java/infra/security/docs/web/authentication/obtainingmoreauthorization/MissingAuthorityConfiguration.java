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

package infra.security.docs.web.authentication.obtainingmoreauthorization;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authorization.AuthorizationManagerFactories;
import infra.security.authorization.AuthorizationManagerFactory;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.SecurityFilterChain;
import infra.stereotype.Component;
import infra.web.ServerHttpExchange;

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class MissingAuthorityConfiguration {

  // tag::httpSecurity[]
  @Bean
  SecurityFilterChain securityFilterChain(HttpSecurity http, ScopeRetrievingAuthenticationEntryPoint oauth2) throws Exception {
    // @formatter:off
		http
			.authorizeHttpRequests((authorize) -> authorize
				.requestMatchers("/profile/**").hasAuthority("SCOPE_profile:read")
				.anyRequest().authenticated()
			)
			.x509(Customizer.withDefaults())
			.oauth2Login(Customizer.withDefaults())
			.exceptionHandling((exceptions) -> exceptions
				.defaultDeniedHandlerForMissingAuthority(oauth2, "SCOPE_profile:read")
			);
		// @formatter:on
    return http.build();
  }
  // end::httpSecurity[]

  // tag::authorizationManagerFactoryBean[]
  @Bean
  AuthorizationManagerFactory<Object> authz() {
    return AuthorizationManagerFactories.multiFactor()
            .requireFactors(FactorGrantedAuthority.X509_AUTHORITY, FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY)
            .build();
  }
  // end::authorizationManagerFactoryBean[]

  // tag::authenticationEntryPoint[]
  @Component
  class ScopeRetrievingAuthenticationEntryPoint implements AuthenticationEntryPoint {
    @Override
    public void commence(ServerHttpExchange context, AuthenticationException authException)
            throws Exception {
      context.sendRedirect("https://authz.example.org/authorize?scope=profile:read");
    }
  }
  // end::authenticationEntryPoint[]

  @Bean
  ClientRegistrationRepository clients() {
    return new InMemoryClientRegistrationRepository(TestClientRegistrations.clientRegistration().build());
  }
}

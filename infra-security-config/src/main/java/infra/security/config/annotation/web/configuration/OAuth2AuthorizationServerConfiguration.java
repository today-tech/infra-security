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

package infra.security.config.annotation.web.configuration;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.Ordered;
import infra.core.annotation.Order;

import java.util.HashSet;
import java.util.Set;

import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import infra.security.oauth2.jwt.JwtDecoder;
import infra.security.oauth2.jwt.NimbusJwtDecoder;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import infra.security.web.SecurityFilterChain;

/**
 * {@link Configuration} for OAuth 2.1 Authorization Server support.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizationServerConfigurer
 */
@Configuration(proxyBeanMethods = false)
public class OAuth2AuthorizationServerConfiguration {

  @Bean
  @Order(Ordered.HIGHEST_PRECEDENCE)
  public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
    // @formatter:off
		http
			.oauth2AuthorizationServer(Customizer.withDefaults())
			.authorizeHttpRequests((authorize) ->
				authorize.anyRequest().authenticated()
			);
		// @formatter:on
    return http.build();
  }

  public static JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
    Set<JWSAlgorithm> jwsAlgs = new HashSet<>();
    jwsAlgs.addAll(JWSAlgorithm.Family.RSA);
    jwsAlgs.addAll(JWSAlgorithm.Family.EC);
    jwsAlgs.addAll(JWSAlgorithm.Family.HMAC_SHA);
    ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
    JWSKeySelector<SecurityContext> jwsKeySelector = new JWSVerificationKeySelector<>(jwsAlgs, jwkSource);
    jwtProcessor.setJWSKeySelector(jwsKeySelector);
    // Override the default Nimbus claims set verifier as NimbusJwtDecoder handles it
    // instead
    jwtProcessor.setJWTClaimsSetVerifier((claims, context) -> {
    });
    return new NimbusJwtDecoder(jwtProcessor);
  }

  @Bean
  RegisterMissingBeanPostProcessor registerMissingBeanPostProcessor() {
    RegisterMissingBeanPostProcessor postProcessor = new RegisterMissingBeanPostProcessor();
    postProcessor.addBeanDefinition(AuthorizationServerSettings.class,
            () -> AuthorizationServerSettings.builder().build());
    return postProcessor;
  }

}

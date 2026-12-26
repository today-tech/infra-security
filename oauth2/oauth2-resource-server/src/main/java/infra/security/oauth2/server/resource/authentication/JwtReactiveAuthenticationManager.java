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

package infra.security.oauth2.server.resource.authentication;

import infra.core.conversion.Converter;
import infra.util.Assert;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.jwt.BadJwtException;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtException;
import infra.security.oauth2.jwt.ReactiveJwtDecoder;
import infra.security.oauth2.server.resource.InvalidBearerTokenException;
import reactor.core.publisher.Mono;

/**
 * A {@link ReactiveAuthenticationManager} for Jwt tokens.
 *
 * @author Rob Winch
 */
public final class JwtReactiveAuthenticationManager implements ReactiveAuthenticationManager {

  private final ReactiveJwtDecoder jwtDecoder;

  private Converter<Jwt, ? extends Mono<? extends AbstractAuthenticationToken>> jwtAuthenticationConverter = new ReactiveJwtAuthenticationConverterAdapter(
          new JwtAuthenticationConverter());

  public JwtReactiveAuthenticationManager(ReactiveJwtDecoder jwtDecoder) {
    Assert.notNull(jwtDecoder, "jwtDecoder is required");
    this.jwtDecoder = jwtDecoder;
  }

  @Override
  public Mono<Authentication> authenticate(Authentication authentication) {
    // @formatter:off
		return Mono.justOrEmpty(authentication)
				.filter((a) -> a instanceof BearerTokenAuthenticationToken)
				.cast(BearerTokenAuthenticationToken.class)
				.map(BearerTokenAuthenticationToken::getToken)
				.flatMap(this.jwtDecoder::decode)
				.flatMap(this.jwtAuthenticationConverter::convert)
				.cast(Authentication.class)
				.onErrorMap(JwtException.class, this::onError);
		// @formatter:on
  }

  /**
   * Use the given {@link Converter} for converting a {@link Jwt} into an
   * {@link AbstractAuthenticationToken}.
   *
   * @param jwtAuthenticationConverter the {@link Converter} to use
   */
  public void setJwtAuthenticationConverter(
          Converter<Jwt, ? extends Mono<? extends AbstractAuthenticationToken>> jwtAuthenticationConverter) {
    Assert.notNull(jwtAuthenticationConverter, "jwtAuthenticationConverter is required");
    this.jwtAuthenticationConverter = jwtAuthenticationConverter;
  }

  private AuthenticationException onError(JwtException ex) {
    if (ex instanceof BadJwtException) {
      return new InvalidBearerTokenException((ex.getMessage() != null) ? ex.getMessage() : "Invalid token", ex);
    }
    return new AuthenticationServiceException(ex.getMessage(), ex);
  }

}

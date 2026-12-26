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
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtClaimNames;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Reactive version of {@link JwtAuthenticationConverter} for converting a {@link Jwt} to
 * a {@link AbstractAuthenticationToken Mono&lt;AbstractAuthenticationToken&gt;}.
 *
 * @author Eric Deandrea
 * @author Marcus Kainth
 */
public final class ReactiveJwtAuthenticationConverter implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

  private Converter<Jwt, Flux<GrantedAuthority>> jwtGrantedAuthoritiesConverter = new ReactiveJwtGrantedAuthoritiesConverterAdapter(
          new JwtGrantedAuthoritiesConverter());

  private String principalClaimName = JwtClaimNames.SUB;

  @Override
  public Mono<AbstractAuthenticationToken> convert(Jwt jwt) {
    // @formatter:off
		return this.jwtGrantedAuthoritiesConverter.convert(jwt)
				.collectList()
				.map((authorities) -> {
					String principalName = jwt.getClaimAsString(this.principalClaimName);
					return new JwtAuthenticationToken(jwt, authorities,
							(principalName != null) ? principalName : "");
				});
		// @formatter:on
  }

  /**
   * Sets the {@link Converter Converter&lt;Jwt, Flux&lt;GrantedAuthority&gt;&gt;} to
   * use. Defaults to a reactive {@link JwtGrantedAuthoritiesConverter}.
   *
   * @param jwtGrantedAuthoritiesConverter The converter
   * @see JwtGrantedAuthoritiesConverter
   */
  public void setJwtGrantedAuthoritiesConverter(
          Converter<Jwt, Flux<GrantedAuthority>> jwtGrantedAuthoritiesConverter) {
    Assert.notNull(jwtGrantedAuthoritiesConverter, "jwtGrantedAuthoritiesConverter is required");
    this.jwtGrantedAuthoritiesConverter = jwtGrantedAuthoritiesConverter;
  }

  /**
   * Sets the principal claim name. Defaults to {@link JwtClaimNames#SUB}.
   *
   * @param principalClaimName The principal claim name
   */
  public void setPrincipalClaimName(String principalClaimName) {
    Assert.hasText(principalClaimName, "principalClaimName cannot be empty");
    this.principalClaimName = principalClaimName;
  }

}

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

import java.util.Collection;

import infra.core.conversion.Converter;
import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.jwt.Jwt;

/**
 * A {@link Converter} that takes a {@link Jwt} and converts it into a
 * {@link BearerTokenAuthentication}.
 *
 * In the process, it will attempt to parse either the "scope" or "scp" attribute,
 * whichever it finds first.
 *
 * It's not intended that this implementation be configured since it is simply an adapter.
 * If you are using, for example, a custom {@link JwtGrantedAuthoritiesConverter}, then
 * it's recommended that you simply create your own {@link Converter} that delegates to
 * your custom {@link JwtGrantedAuthoritiesConverter} and instantiates the appropriate
 * {@link BearerTokenAuthentication}.
 *
 * @author Josh Cummings
 * @author Andrey Litvitski
 */
public final class JwtBearerTokenAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

  private Converter<Jwt, Collection<GrantedAuthority>> jwtGrantedAuthoritiesConverter = new JwtGrantedAuthoritiesConverter();

  private Converter<Jwt, OAuth2AuthenticatedPrincipal> jwtPrincipalConverter = (
          jwt) -> new DefaultOAuth2AuthenticatedPrincipal(jwt.getClaims(),
          this.jwtGrantedAuthoritiesConverter.convert(jwt));

  @Override
  public AbstractAuthenticationToken convert(Jwt jwt) {
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(),
            jwt.getIssuedAt(), jwt.getExpiresAt());
    Collection<GrantedAuthority> authorities = this.jwtGrantedAuthoritiesConverter.convert(jwt);
    OAuth2AuthenticatedPrincipal principal = this.jwtPrincipalConverter.convert(jwt);
    return new BearerTokenAuthentication(principal, accessToken, authorities);
  }

  /**
   * Sets the {@link Converter Converter&lt;Jwt, OAuth2AuthenticatedPrincipal&gt;} to
   * use.
   * <p>
   * By default, constructs a {@link DefaultOAuth2AuthenticatedPrincipal} based on the
   * claims and authorities derived from the {@link Jwt}.
   *
   * @param jwtPrincipalConverter The converter
   */
  public void setJwtPrincipalConverter(Converter<Jwt, OAuth2AuthenticatedPrincipal> jwtPrincipalConverter) {
    Assert.notNull(jwtPrincipalConverter, "jwtPrincipalConverter is required");
    this.jwtPrincipalConverter = jwtPrincipalConverter;
  }

}

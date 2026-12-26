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

package infra.security.oauth2.server.resource.web.authentication;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.core.Authentication;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import infra.security.oauth2.server.resource.web.BearerTokenResolver;
import infra.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * Implementation of {@link AuthenticationConverter}, that converts request to
 * {@link BearerTokenAuthenticationToken}
 *
 * @author Max Batischev
 * @author Josh Cummings
 */
public final class BearerTokenAuthenticationConverter implements AuthenticationConverter {

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private BearerTokenResolver bearerTokenResolver = new DefaultBearerTokenResolver();

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    String token = this.bearerTokenResolver.resolve(request);
    if (StringUtils.hasText(token)) {
      BearerTokenAuthenticationToken authenticationToken = new BearerTokenAuthenticationToken(token);
      authenticationToken.setDetails(this.authenticationDetailsSource.buildDetails(request));
      return authenticationToken;
    }
    return null;
  }

  public void setBearerTokenResolver(BearerTokenResolver bearerTokenResolver) {
    Assert.notNull(bearerTokenResolver, "bearerTokenResolver is required");
    this.bearerTokenResolver = bearerTokenResolver;
  }

  /**
   * Set the {@link AuthenticationDetailsSource} to use. Defaults to
   * {@link WebAuthenticationDetailsSource}.
   *
   * @param authenticationDetailsSource the {@code AuthenticationDetailsSource} to use
   */
  public void setAuthenticationDetailsSource(
          AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "authenticationDetailsSource is required");
    this.authenticationDetailsSource = authenticationDetailsSource;
  }

}

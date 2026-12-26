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

import java.util.Collections;

import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;

/**
 * An {@link Authentication} that contains a
 * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
 * Token</a>.
 *
 * Used by {@link BearerTokenAuthenticationFilter} to prepare an authentication attempt
 * and supported by {@link JwtAuthenticationProvider}.
 *
 * @author Josh Cummings
 */
public class BearerTokenAuthenticationToken extends AbstractAuthenticationToken {

  private static final long serialVersionUID = 1L;

  private final String token;

  /**
   * Create a {@code BearerTokenAuthenticationToken} using the provided parameter(s)
   *
   * @param token - the bearer token
   */
  public BearerTokenAuthenticationToken(String token) {
    super(Collections.emptyList());
    Assert.hasText(token, "token cannot be empty");
    this.token = token;
  }

  /**
   * Get the
   * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
   * Token</a>
   *
   * @return the token that proves the caller's authority to perform the
   * {@link infra.web.ServerHttpExchange}
   */
  public String getToken() {
    return this.token;
  }

  @Override
  public Object getCredentials() {
    return this.getToken();
  }

  @Override
  public Object getPrincipal() {
    return this.getToken();
  }

}

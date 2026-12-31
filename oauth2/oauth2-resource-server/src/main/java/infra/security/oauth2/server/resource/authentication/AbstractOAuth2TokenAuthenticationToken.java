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

import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.Map;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2Token;
import infra.security.oauth2.jwt.Jwt;
import infra.util.Assert;

/**
 * Base class for {@link AbstractAuthenticationToken} implementations that expose common
 * attributes between different OAuth 2.0 Access Token Formats.
 *
 * <p>
 * For example, a {@link Jwt} could expose its {@link Jwt#getClaims() claims} via
 * {@link #getTokenAttributes()} or an &quot;Introspected&quot; OAuth 2.0 Access Token
 * could expose the attributes of the Introspection Response via
 * {@link #getTokenAttributes()}.
 *
 * @author Joe Grandja
 * @see OAuth2AccessToken
 * @see Jwt
 * @see <a target="_blank" href="https://tools.ietf.org/search/rfc7662#section-2.2">2.2
 * Introspection Response</a>
 */
public abstract class AbstractOAuth2TokenAuthenticationToken<T extends OAuth2Token>
        extends AbstractAuthenticationToken {

  private static final long serialVersionUID = 1L;

  private Object principal;

  private Object credentials;

  private T token;

  /**
   * Sub-class constructor.
   */
  protected AbstractOAuth2TokenAuthenticationToken(T token) {
    this(token, null);
  }

  /**
   * Sub-class constructor.
   *
   * @param authorities the authorities assigned to the Access Token, or {@code null}
   */
  protected AbstractOAuth2TokenAuthenticationToken(T token,
          @Nullable Collection<? extends GrantedAuthority> authorities) {
    this(token, token, token, authorities);
  }

  protected AbstractOAuth2TokenAuthenticationToken(T token, Object principal, Object credentials,
          @Nullable Collection<? extends GrantedAuthority> authorities) {

    super(authorities);
    Assert.notNull(token, "token is required");
    Assert.notNull(principal, "principal is required");
    this.principal = principal;
    this.credentials = credentials;
    this.token = token;
  }

  protected AbstractOAuth2TokenAuthenticationToken(AbstractOAuth2TokenAuthenticationBuilder<T, ?> builder) {
    super(builder);
    Assert.notNull(builder.credentials, "token is required");
    Assert.notNull(builder.principal, "principal is required");
    this.principal = builder.principal;
    this.credentials = builder.credentials;
    this.token = builder.token;
  }

  @Override
  public Object getPrincipal() {
    return this.principal;
  }

  @Override
  public Object getCredentials() {
    return this.credentials;
  }

  /**
   * Get the token bound to this {@link Authentication}.
   */
  public final T getToken() {
    return this.token;
  }

  /**
   * Returns the attributes of the access token.
   *
   * @return a {@code Map} of the attributes in the access token.
   */
  public abstract Map<String, Object> getTokenAttributes();

  /**
   * A builder for {@link AbstractOAuth2TokenAuthenticationToken} implementations
   *
   * @param <T> the type of {@link OAuth2Token} used for authentication
   * @param <B> the concrete builder type returned by fluent methods
   */
  public abstract static class AbstractOAuth2TokenAuthenticationBuilder<T extends OAuth2Token, B extends AbstractOAuth2TokenAuthenticationBuilder<T, B>>
          extends AbstractAuthenticationBuilder<B> {

    private Object principal;

    private Object credentials;

    private T token;

    protected AbstractOAuth2TokenAuthenticationBuilder(AbstractOAuth2TokenAuthenticationToken<T> token) {
      super(token);
      this.principal = token.getPrincipal();
      this.credentials = token.getCredentials();
      this.token = token.getToken();
    }

    @Override
    public B principal(@Nullable Object principal) {
      Assert.notNull(principal, "principal is required");
      this.principal = principal;
      return (B) this;
    }

    @Override
    public B credentials(@Nullable Object credentials) {
      Assert.notNull(credentials, "credentials is required");
      this.credentials = credentials;
      return (B) this;
    }

    /**
     * The OAuth 2.0 Token to use
     *
     * @param token the token to use
     * @return the {@link Builder} for further configurations
     */
    public B token(T token) {
      Assert.notNull(token, "token is required");
      this.token = token;
      return (B) this;
    }

  }

}

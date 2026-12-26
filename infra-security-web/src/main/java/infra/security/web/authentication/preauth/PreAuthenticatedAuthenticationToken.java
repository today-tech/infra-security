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

package infra.security.web.authentication.preauth;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Collection;

import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;

/**
 * {@link Authentication} implementation for
 * pre-authenticated authentication.
 *
 * @author Ruud Senden
 */
public class PreAuthenticatedAuthenticationToken extends AbstractAuthenticationToken {

  @Serial
  private static final long serialVersionUID = 1L;

  private final Object principal;

  private final @Nullable Object credentials;

  /**
   * Constructor used for an authentication request. The
   * {@link Authentication#isAuthenticated()} will
   * return <code>false</code>.
   *
   * @param aPrincipal The pre-authenticated principal
   * @param aCredentials The pre-authenticated credentials
   */
  public PreAuthenticatedAuthenticationToken(Object aPrincipal, @Nullable Object aCredentials) {
    super((Collection<? extends GrantedAuthority>) null);
    this.principal = aPrincipal;
    this.credentials = aCredentials;
  }

  /**
   * Constructor used for an authentication response. The
   * {@link Authentication#isAuthenticated()} will
   * return <code>true</code>.
   *
   * @param aPrincipal The authenticated principal
   * @param anAuthorities The granted authorities
   */
  public PreAuthenticatedAuthenticationToken(Object aPrincipal, @Nullable Object aCredentials,
          Collection<? extends GrantedAuthority> anAuthorities) {
    super(anAuthorities);
    this.principal = aPrincipal;
    this.credentials = aCredentials;
    setAuthenticated(true);
  }

  protected PreAuthenticatedAuthenticationToken(Builder<?> builder) {
    super(builder);
    this.principal = builder.principal;
    this.credentials = builder.credentials;
  }

  /**
   * Get the credentials
   */
  @Override
  public @Nullable Object getCredentials() {
    return this.credentials;
  }

  /**
   * Get the principal
   */
  @Override
  public Object getPrincipal() {
    return this.principal;
  }

  @Override
  public Builder<?> toBuilder() {
    return new Builder<>(this);
  }

  /**
   * A builder of {@link PreAuthenticatedAuthenticationToken} instances
   *
   */
  public static class Builder<B extends Builder<B>> extends AbstractAuthenticationBuilder<B> {

    private Object principal;

    private @Nullable Object credentials;

    protected Builder(PreAuthenticatedAuthenticationToken token) {
      super(token);
      this.principal = token.principal;
      this.credentials = token.credentials;
    }

    @Override
    public B principal(@Nullable Object principal) {
      Assert.notNull(principal, "principal is required");
      this.principal = principal;
      return (B) this;
    }

    @Override
    public B credentials(@Nullable Object credentials) {
      this.credentials = credentials;
      return (B) this;
    }

    @Override
    public PreAuthenticatedAuthenticationToken build() {
      return new PreAuthenticatedAuthenticationToken(this);
    }

  }

}

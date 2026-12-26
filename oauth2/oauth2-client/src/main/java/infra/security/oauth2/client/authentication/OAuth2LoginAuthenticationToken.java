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

package infra.security.oauth2.client.authentication;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Collection;
import java.util.Collections;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.GrantedAuthority;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2RefreshToken;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import infra.security.oauth2.core.user.OAuth2User;
import infra.util.Assert;

/**
 * An {@link AbstractAuthenticationToken} for OAuth 2.0 Login, which leverages the OAuth
 * 2.0 Authorization Code Grant Flow.
 *
 * @author Joe Grandja
 * @see AbstractAuthenticationToken
 * @see OAuth2User
 * @see ClientRegistration
 * @see OAuth2AuthorizationExchange
 * @see OAuth2AccessToken
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-4.1">Section
 * 4.1 Authorization Code Grant Flow</a>
 */
public class OAuth2LoginAuthenticationToken extends AbstractAuthenticationToken {

  @Serial
  private static final long serialVersionUID = 1L;

  private final ClientRegistration clientRegistration;

  private final OAuth2AuthorizationExchange authorizationExchange;

  private @Nullable OAuth2User principal;

  private @Nullable OAuth2AccessToken accessToken;

  private @Nullable OAuth2RefreshToken refreshToken;

  /**
   * This constructor should be used when the Authorization Request/Response is
   * complete.
   *
   * @param clientRegistration the client registration
   * @param authorizationExchange the authorization exchange
   */
  public OAuth2LoginAuthenticationToken(ClientRegistration clientRegistration,
          OAuth2AuthorizationExchange authorizationExchange) {
    super(Collections.emptyList());
    Assert.notNull(clientRegistration, "clientRegistration is required");
    Assert.notNull(authorizationExchange, "authorizationExchange is required");
    this.clientRegistration = clientRegistration;
    this.authorizationExchange = authorizationExchange;
    this.setAuthenticated(false);
  }

  /**
   * This constructor should be used when the Access Token Request/Response is complete,
   * which indicates that the Authorization Code Grant flow has fully completed and
   * OAuth 2.0 Login has been achieved.
   *
   * @param clientRegistration the client registration
   * @param authorizationExchange the authorization exchange
   * @param principal the user {@code Principal} registered with the OAuth 2.0 Provider
   * @param authorities the authorities granted to the user
   * @param accessToken the access token credential
   */
  public OAuth2LoginAuthenticationToken(ClientRegistration clientRegistration,
          OAuth2AuthorizationExchange authorizationExchange, OAuth2User principal,
          Collection<? extends GrantedAuthority> authorities, OAuth2AccessToken accessToken) {
    this(clientRegistration, authorizationExchange, principal, authorities, accessToken, null);
  }

  /**
   * This constructor should be used when the Access Token Request/Response is complete,
   * which indicates that the Authorization Code Grant flow has fully completed and
   * OAuth 2.0 Login has been achieved.
   *
   * @param clientRegistration the client registration
   * @param authorizationExchange the authorization exchange
   * @param principal the user {@code Principal} registered with the OAuth 2.0 Provider
   * @param authorities the authorities granted to the user
   * @param accessToken the access token credential
   * @param refreshToken the refresh token credential
   */
  public OAuth2LoginAuthenticationToken(ClientRegistration clientRegistration,
          OAuth2AuthorizationExchange authorizationExchange, OAuth2User principal,
          Collection<? extends GrantedAuthority> authorities, OAuth2AccessToken accessToken,
          @Nullable OAuth2RefreshToken refreshToken) {
    super(authorities);
    Assert.notNull(clientRegistration, "clientRegistration is required");
    Assert.notNull(authorizationExchange, "authorizationExchange is required");
    Assert.notNull(principal, "principal is required");
    Assert.notNull(accessToken, "accessToken is required");
    this.clientRegistration = clientRegistration;
    this.authorizationExchange = authorizationExchange;
    this.principal = principal;
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
    this.setAuthenticated(true);
  }

  @Override
  public @Nullable OAuth2User getPrincipal() {
    return this.principal;
  }

  @Override
  public Object getCredentials() {
    return "";
  }

  /**
   * Returns the {@link ClientRegistration client registration}.
   *
   * @return the {@link ClientRegistration}
   */
  public ClientRegistration getClientRegistration() {
    return this.clientRegistration;
  }

  /**
   * Returns the {@link OAuth2AuthorizationExchange authorization exchange}.
   *
   * @return the {@link OAuth2AuthorizationExchange}
   */
  public OAuth2AuthorizationExchange getAuthorizationExchange() {
    return this.authorizationExchange;
  }

  /**
   * Returns the {@link OAuth2AccessToken access token}.
   *
   * @return the {@link OAuth2AccessToken}
   */
  public @Nullable OAuth2AccessToken getAccessToken() {
    return this.accessToken;
  }

  /**
   * Returns the {@link OAuth2RefreshToken refresh token}.
   *
   * @return the {@link OAuth2RefreshToken}
   */
  public @Nullable OAuth2RefreshToken getRefreshToken() {
    return this.refreshToken;
  }

}

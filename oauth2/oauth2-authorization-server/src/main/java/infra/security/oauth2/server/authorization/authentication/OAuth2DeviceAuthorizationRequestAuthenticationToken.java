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

package infra.security.oauth2.server.authorization.authentication;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2DeviceCode;
import infra.security.oauth2.core.OAuth2UserCode;

/**
 * An {@link Authentication} implementation for the Device Authorization Request used in
 * the OAuth 2.0 Device Authorization Grant.
 *
 * @author Steve Riesenberg
 * @see AbstractAuthenticationToken
 * @see OAuth2ClientAuthenticationToken
 * @see OAuth2DeviceAuthorizationRequestAuthenticationProvider
 */
public class OAuth2DeviceAuthorizationRequestAuthenticationToken extends AbstractAuthenticationToken {

  @Serial
  private static final long serialVersionUID = -561059025431630645L;

  private final Authentication clientPrincipal;

  private final @Nullable String authorizationUri;

  private final Set<String> scopes;

  private final @Nullable OAuth2DeviceCode deviceCode;

  private final @Nullable OAuth2UserCode userCode;

  private final Map<String, Object> additionalParameters;

  /**
   * Constructs an {@code OAuth2DeviceAuthorizationRequestAuthenticationToken} using the
   * provided parameters.
   *
   * @param clientPrincipal the authenticated client principal
   * @param authorizationUri the authorization {@code URI}
   * @param scopes the requested scope(s)
   * @param additionalParameters the additional parameters
   */
  public OAuth2DeviceAuthorizationRequestAuthenticationToken(Authentication clientPrincipal, String authorizationUri,
          @Nullable Set<String> scopes, @Nullable Map<String, Object> additionalParameters) {
    super(Collections.emptyList());
    Assert.notNull(clientPrincipal, "clientPrincipal is required");
    Assert.hasText(authorizationUri, "authorizationUri cannot be empty");
    this.clientPrincipal = clientPrincipal;
    this.authorizationUri = authorizationUri;
    this.scopes = Collections.unmodifiableSet((scopes != null) ? new HashSet<>(scopes) : Collections.emptySet());
    this.additionalParameters = Collections.unmodifiableMap(
            (additionalParameters != null) ? new HashMap<>(additionalParameters) : Collections.emptyMap());
    this.deviceCode = null;
    this.userCode = null;
  }

  /**
   * Constructs an {@code OAuth2DeviceAuthorizationRequestAuthenticationToken} using the
   * provided parameters.
   *
   * @param clientPrincipal the authenticated client principal
   * @param scopes the requested scope(s)
   * @param deviceCode the {@link OAuth2DeviceCode}
   * @param userCode the {@link OAuth2UserCode}
   */
  public OAuth2DeviceAuthorizationRequestAuthenticationToken(Authentication clientPrincipal,
          @Nullable Set<String> scopes, OAuth2DeviceCode deviceCode, OAuth2UserCode userCode) {
    super(Collections.emptyList());
    Assert.notNull(clientPrincipal, "clientPrincipal is required");
    Assert.notNull(deviceCode, "deviceCode is required");
    Assert.notNull(userCode, "userCode is required");
    this.clientPrincipal = clientPrincipal;
    this.scopes = Collections.unmodifiableSet((scopes != null) ? new HashSet<>(scopes) : Collections.emptySet());
    this.deviceCode = deviceCode;
    this.userCode = userCode;
    this.authorizationUri = null;
    this.additionalParameters = Collections.emptyMap();
    setAuthenticated(true);
  }

  @Override
  public Object getPrincipal() {
    return this.clientPrincipal;
  }

  @Override
  public Object getCredentials() {
    return "";
  }

  /**
   * Returns the authorization {@code URI}.
   *
   * @return the authorization {@code URI}
   */
  public @Nullable String getAuthorizationUri() {
    return this.authorizationUri;
  }

  /**
   * Returns the requested scope(s).
   *
   * @return the requested scope(s)
   */
  public Set<String> getScopes() {
    return this.scopes;
  }

  /**
   * Returns the device code.
   *
   * @return the device code
   */
  public @Nullable OAuth2DeviceCode getDeviceCode() {
    return this.deviceCode;
  }

  /**
   * Returns the user code.
   *
   * @return the user code
   */
  public @Nullable OAuth2UserCode getUserCode() {
    return this.userCode;
  }

  /**
   * Returns the additional parameters.
   *
   * @return the additional parameters
   */
  public Map<String, Object> getAdditionalParameters() {
    return this.additionalParameters;
  }

}

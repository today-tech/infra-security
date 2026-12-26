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
import java.util.Map;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.oauth2.core.AuthorizationGrantType;

/**
 * An {@link Authentication} implementation for the Device Access Token Request used in
 * the OAuth 2.0 Device Authorization Grant.
 *
 * @author Steve Riesenberg
 * @see OAuth2AuthorizationGrantAuthenticationToken
 * @see OAuth2DeviceCodeAuthenticationProvider
 */
public class OAuth2DeviceCodeAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

  @Serial
  private static final long serialVersionUID = 8364555864666204030L;

  private final String deviceCode;

  /**
   * Constructs an {@code OAuth2DeviceCodeAuthenticationToken} using the provided
   * parameters.
   *
   * @param deviceCode the device code
   * @param clientPrincipal the authenticated client principal
   * @param additionalParameters the additional parameters
   */
  public OAuth2DeviceCodeAuthenticationToken(String deviceCode, Authentication clientPrincipal,
          @Nullable Map<String, Object> additionalParameters) {
    super(AuthorizationGrantType.DEVICE_CODE, clientPrincipal, additionalParameters);
    Assert.hasText(deviceCode, "deviceCode cannot be empty");
    this.deviceCode = deviceCode;
  }

  /**
   * Returns the device code.
   *
   * @return the device code
   */
  public String getDeviceCode() {
    return this.deviceCode;
  }

}

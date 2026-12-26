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

package infra.security.oauth2.server.authorization.web;

import java.io.IOException;

import infra.http.HttpMethod;
import infra.http.converter.HttpMessageConverter;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2DeviceCode;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2UserCode;
import infra.security.oauth2.core.endpoint.OAuth2DeviceAuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2DeviceAuthorizationResponseHttpMessageConverter;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2DeviceAuthorizationRequestAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.RedirectUrlBuilder;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;
import infra.web.util.UriComponentsBuilder;

/**
 * A {@code Filter} for the OAuth 2.0 Device Authorization endpoint, which handles the
 * processing of the OAuth 2.0 Device Authorization Request.
 *
 * @author Steve Riesenberg
 * @see AuthenticationManager
 * @see OAuth2DeviceAuthorizationRequestAuthenticationConverter
 * @see OAuth2DeviceAuthorizationRequestAuthenticationProvider
 * @see <a target="_blank" href="https://datatracker.ietf.org/doc/html/rfc8628">OAuth 2.0
 * Device Authorization Grant</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc8628#section-3.1">Section 3.1 Device
 * Authorization Request</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc8628#section-3.2">Section 3.2 Device
 * Authorization Response</a>
 */
public final class OAuth2DeviceAuthorizationEndpointFilter extends GenericFilterBean {

  private static final String DEFAULT_DEVICE_AUTHORIZATION_ENDPOINT_URI = "/oauth2/device_authorization";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher deviceAuthorizationEndpointMatcher;

  private final HttpMessageConverter<OAuth2DeviceAuthorizationResponse> deviceAuthorizationHttpResponseConverter = new OAuth2DeviceAuthorizationResponseHttpMessageConverter();

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::sendDeviceAuthorizationResponse;

  private AuthenticationFailureHandler authenticationFailureHandler = new OAuth2ErrorAuthenticationFailureHandler();

  private String verificationUri = OAuth2DeviceVerificationEndpointFilter.DEFAULT_DEVICE_VERIFICATION_ENDPOINT_URI;

  /**
   * Constructs an {@code OAuth2DeviceAuthorizationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OAuth2DeviceAuthorizationEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_DEVICE_AUTHORIZATION_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OAuth2DeviceAuthorizationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   * @param deviceAuthorizationEndpointUri the endpoint {@code URI} for device
   * authorization requests
   */
  public OAuth2DeviceAuthorizationEndpointFilter(AuthenticationManager authenticationManager,
          String deviceAuthorizationEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(deviceAuthorizationEndpointUri, "deviceAuthorizationEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.deviceAuthorizationEndpointMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, deviceAuthorizationEndpointUri);
    this.authenticationConverter = new OAuth2DeviceAuthorizationRequestAuthenticationConverter();
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.deviceAuthorizationEndpointMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    try {
      Authentication deviceAuthorizationRequestAuthentication = this.authenticationConverter.convert(request);
      Assert.notNull(deviceAuthorizationRequestAuthentication, "deviceAuthorizationRequestAuthentication is required");
      if (deviceAuthorizationRequestAuthentication instanceof AbstractAuthenticationToken authenticationToken) {
        authenticationToken.setDetails(this.authenticationDetailsSource.buildDetails(request));
      }

      Authentication deviceAuthorizationRequestAuthenticationResult = this.authenticationManager
              .authenticate(deviceAuthorizationRequestAuthentication);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, deviceAuthorizationRequestAuthenticationResult);
    }
    catch (OAuth2AuthenticationException ex) {
      SecurityContextHolder.clearContext();
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Device authorization request failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
  }

  /**
   * Sets the {@link AuthenticationDetailsSource} used for building an authentication
   * details instance from {@link ServerHttpExchange}.
   *
   * @param authenticationDetailsSource the {@link AuthenticationDetailsSource} used for
   * building an authentication details instance from {@link ServerHttpExchange}
   */
  public void setAuthenticationDetailsSource(
          AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "authenticationDetailsSource is required");
    this.authenticationDetailsSource = authenticationDetailsSource;
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract a Device
   * Authorization Request from {@link ServerHttpExchange} to an instance of
   * {@link OAuth2DeviceAuthorizationRequestAuthenticationToken} used for authenticating
   * the request.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract a Device Authorization Request from
   * {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OAuth2DeviceAuthorizationRequestAuthenticationToken} and returning the
   * {@link OAuth2DeviceAuthorizationResponse Device Authorization Response}.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OAuth2DeviceAuthorizationRequestAuthenticationToken}
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler authenticationSuccessHandler) {
    Assert.notNull(authenticationSuccessHandler, "authenticationSuccessHandler is required");
    this.authenticationSuccessHandler = authenticationSuccessHandler;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} used for handling an
   * {@link OAuth2AuthenticationException} and returning the {@link OAuth2Error Error
   * Response}.
   *
   * @param authenticationFailureHandler the {@link AuthenticationFailureHandler} used
   * for handling an {@link OAuth2AuthenticationException}
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler authenticationFailureHandler) {
    Assert.notNull(authenticationFailureHandler, "authenticationFailureHandler is required");
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  /**
   * Sets the end-user verification {@code URI} on the authorization server.
   *
   * @param verificationUri the end-user verification {@code URI} on the authorization
   * server
   * @see <a target="_blank" href=
   * "https://datatracker.ietf.org/doc/html/rfc8628#section-3.2">Section 3.2 Device
   * Authorization Response</a>
   */
  public void setVerificationUri(String verificationUri) {
    Assert.hasText(verificationUri, "verificationUri cannot be empty");
    this.verificationUri = verificationUri;
  }

  private void sendDeviceAuthorizationResponse(ServerHttpExchange request, Authentication authentication) throws IOException {
    var deviceAuthorizationRequestAuthentication = (OAuth2DeviceAuthorizationRequestAuthenticationToken) authentication;

    OAuth2DeviceCode deviceCode = deviceAuthorizationRequestAuthentication.getDeviceCode();
    Assert.notNull(deviceCode, "deviceCode is required");
    OAuth2UserCode userCode = deviceAuthorizationRequestAuthentication.getUserCode();
    Assert.notNull(userCode, "userCode is required");

    // Generate the fully-qualified verification URI
    UriComponentsBuilder uriComponentsBuilder = UriComponentsBuilder.forURIString(resolveVerificationUri(request));
    String verificationUri = uriComponentsBuilder.build().toUriString();
    String verificationUriComplete = uriComponentsBuilder
            .queryParam(OAuth2ParameterNames.USER_CODE, userCode.getTokenValue())
            .build().toUriString();

    OAuth2DeviceAuthorizationResponse deviceAuthorizationResponse =
            OAuth2DeviceAuthorizationResponse.with(deviceCode, userCode)
                    .verificationUri(verificationUri)
                    .verificationUriComplete(verificationUriComplete)
                    .build();

    this.deviceAuthorizationHttpResponseConverter.write(deviceAuthorizationResponse, null, request.asHttpOutputMessage());
  }

  private String resolveVerificationUri(ServerHttpExchange request) {
    if (UrlUtils.isAbsoluteUrl(this.verificationUri)) {
      return this.verificationUri;
    }
    RedirectUrlBuilder urlBuilder = new RedirectUrlBuilder();
    urlBuilder.setScheme(request.getScheme());
    urlBuilder.setServerName(request.getServerName());
    urlBuilder.setPort(request.getServerPort());
    urlBuilder.setPath(this.verificationUri);
    return urlBuilder.getUrl();
  }

}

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

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationToken;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2DeviceAuthorizationConsentAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2DeviceVerificationAuthenticationConverter;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.DelegatingAuthenticationConverter;
import infra.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.RedirectUrlBuilder;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AndRequestMatcher;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;
import infra.web.util.UriComponentsBuilder;

/**
 * A {@code Filter} for the OAuth 2.0 Device Authorization Grant, which handles the
 * processing of the Device Verification Request (submission of the user code) and the
 * Device Authorization Consent.
 *
 * @author Steve Riesenberg
 * @see AuthenticationManager
 * @see OAuth2DeviceVerificationAuthenticationConverter
 * @see OAuth2DeviceVerificationAuthenticationProvider
 * @see OAuth2DeviceAuthorizationConsentAuthenticationConverter
 * @see OAuth2DeviceAuthorizationConsentAuthenticationProvider
 * @see <a target="_blank" href="https://datatracker.ietf.org/doc/html/rfc8628">OAuth 2.0
 * Device Authorization Grant</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc8628#section-3.3">Section 3.3 User
 * Interaction</a>
 */
public final class OAuth2DeviceVerificationEndpointFilter extends GenericFilterBean {

  static final String DEFAULT_DEVICE_VERIFICATION_ENDPOINT_URI = "/oauth2/device_verification";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher deviceVerificationEndpointMatcher;

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = new SimpleUrlAuthenticationSuccessHandler(
          "/?success");

  private AuthenticationFailureHandler authenticationFailureHandler = this::sendErrorResponse;

  private @Nullable String consentPage;

  /**
   * Constructs an {@code OAuth2DeviceVerificationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OAuth2DeviceVerificationEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_DEVICE_VERIFICATION_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OAuth2DeviceVerificationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   * @param deviceVerificationEndpointUri the endpoint {@code URI} for device
   * verification requests
   */
  public OAuth2DeviceVerificationEndpointFilter(AuthenticationManager authenticationManager,
          String deviceVerificationEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(deviceVerificationEndpointUri, "deviceVerificationEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.deviceVerificationEndpointMatcher = createDefaultRequestMatcher(deviceVerificationEndpointUri);
    // @formatter:off
		this.authenticationConverter = new DelegatingAuthenticationConverter(
				Arrays.asList(
						new OAuth2DeviceVerificationAuthenticationConverter(),
						new OAuth2DeviceAuthorizationConsentAuthenticationConverter()));
		// @formatter:on
  }

  private RequestMatcher createDefaultRequestMatcher(String deviceVerificationEndpointUri) {
    RequestMatcher verificationRequestGetMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, deviceVerificationEndpointUri);
    RequestMatcher verificationRequestPostMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, deviceVerificationEndpointUri);
    RequestMatcher userCodeParameterMatcher = (
            request) -> request.getParameter(OAuth2ParameterNames.USER_CODE) != null;

    return new AndRequestMatcher(
            new OrRequestMatcher(verificationRequestGetMatcher, verificationRequestPostMatcher),
            userCodeParameterMatcher);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.deviceVerificationEndpointMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    try {
      Authentication authentication = this.authenticationConverter.convert(request);
      Assert.notNull(authentication, "authentication is required");
      if (authentication instanceof AbstractAuthenticationToken authenticationToken) {
        authenticationToken.setDetails(this.authenticationDetailsSource.buildDetails(request));
      }

      Authentication authenticationResult = this.authenticationManager.authenticate(authentication);
      if (authenticationResult instanceof OAuth2DeviceAuthorizationConsentAuthenticationToken) {
        if (this.logger.isTraceEnabled()) {
          this.logger.trace("Device authorization consent is required");
        }
        sendAuthorizationConsent(request, authenticationResult);
        return;
      }

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, authenticationResult);
    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Device verification request failed: {}", ex.getError(), ex);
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
   * Verification Request (or Device Authorization Consent) from
   * {@link ServerHttpExchange} to an instance of
   * {@link OAuth2DeviceVerificationAuthenticationToken} or
   * {@link OAuth2DeviceAuthorizationConsentAuthenticationToken} used for authenticating
   * the request.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract a Device Verification Request (or Device Authorization
   * Consent) from {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OAuth2DeviceVerificationAuthenticationToken} and returning the response.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OAuth2DeviceVerificationAuthenticationToken}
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
   * Specify the URI to redirect Resource Owners to if consent is required. A default
   * consent page will be generated when this attribute is not specified.
   *
   * @param consentPage the URI of the custom consent page to redirect to if consent is
   * required (e.g. "/oauth2/consent")
   */
  public void setConsentPage(String consentPage) {
    this.consentPage = consentPage;
  }

  private void sendAuthorizationConsent(ServerHttpExchange request,
          Authentication authentication) throws IOException {

    OAuth2DeviceAuthorizationConsentAuthenticationToken authorizationConsentAuthentication = (OAuth2DeviceAuthorizationConsentAuthenticationToken) authentication;

    String clientId = authorizationConsentAuthentication.getClientId();
    Authentication principal = (Authentication) authorizationConsentAuthentication.getPrincipal();
    Set<String> requestedScopes = (authorizationConsentAuthentication.getRequestedScopes() != null)
            ? authorizationConsentAuthentication.getRequestedScopes() : Collections.emptySet();
    Set<String> authorizedScopes = authorizationConsentAuthentication.getScopes();
    String state = authorizationConsentAuthentication.getState();
    String userCode = authorizationConsentAuthentication.getUserCode();

    if (hasConsentUri()) {
      String redirectUri = UriComponentsBuilder.forURIString(resolveConsentUri(request))
              .queryParam(OAuth2ParameterNames.SCOPE, String.join(" ", requestedScopes))
              .queryParam(OAuth2ParameterNames.CLIENT_ID, clientId)
              .queryParam(OAuth2ParameterNames.STATE, state)
              .queryParam(OAuth2ParameterNames.USER_CODE, userCode)
              .toUriString();
      this.redirectStrategy.sendRedirect(request, redirectUri);
    }
    else {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Displaying generated consent screen");
      }
      Map<String, String> additionalParameters = new HashMap<>();
      additionalParameters.put(OAuth2ParameterNames.USER_CODE, userCode);
      DefaultConsentPage.displayConsent(request, clientId, principal, requestedScopes, authorizedScopes,
              state, additionalParameters);
    }
  }

  private boolean hasConsentUri() {
    return StringUtils.hasText(this.consentPage);
  }

  private String resolveConsentUri(ServerHttpExchange request) {
    Assert.hasText(this.consentPage, "consentPage cannot be empty");
    if (UrlUtils.isAbsoluteUrl(this.consentPage)) {
      return this.consentPage;
    }
    RedirectUrlBuilder urlBuilder = new RedirectUrlBuilder();
    urlBuilder.setScheme(request.getScheme());
    urlBuilder.setServerName(request.getServerName());
    urlBuilder.setPort(request.getServerPort());
    urlBuilder.setPath(this.consentPage);
    return urlBuilder.getUrl();
  }

  private void sendErrorResponse(ServerHttpExchange request, AuthenticationException authenticationException) throws IOException {
    OAuth2Error error = ((OAuth2AuthenticationException) authenticationException).getError();
    request.sendError(HttpStatus.BAD_REQUEST.value(), error.toString());
  }

}

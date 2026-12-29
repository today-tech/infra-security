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
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.function.Consumer;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.uri.UriComponentsBuilder;
import infra.http.uri.UriUtils;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.session.SessionRegistry;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.PkceParameterNames;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.RegisteredClientRepository;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter;
import infra.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationConsentAuthenticationConverter;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.DelegatingAuthenticationConverter;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.RedirectUrlBuilder;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AndRequestMatcher;
import infra.security.web.util.matcher.NegatedRequestMatcher;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.ReflectionUtils;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} for the OAuth 2.0 Authorization Code Grant, which handles the
 * processing of the OAuth 2.0 Authorization Request and Consent.
 *
 * @author Joe Grandja
 * @author Paurav Munshi
 * @author Daniel Garnier-Moiroux
 * @author Anoop Garlapati
 * @author Dmitriy Dubson
 * @see AuthenticationManager
 * @see OAuth2AuthorizationCodeRequestAuthenticationProvider
 * @see OAuth2AuthorizationConsentAuthenticationProvider
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1">Section 4.1 Authorization
 * Code Grant</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.1">Section 4.1.1
 * Authorization Request</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2">Section 4.1.2
 * Authorization Response</a>
 */
public final class OAuth2AuthorizationEndpointFilter extends GenericFilterBean {

  /**
   * The default endpoint {@code URI} for authorization requests.
   */
  private static final String DEFAULT_AUTHORIZATION_ENDPOINT_URI = "/oauth2/authorize";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher authorizationEndpointMatcher;

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private AuthenticationConverter authenticationConverter;

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::sendAuthorizationResponse;

  private AuthenticationFailureHandler authenticationFailureHandler = this::sendErrorResponse;

  private SessionAuthenticationStrategy sessionAuthenticationStrategy = (authentication, request) -> {
  };

  private @Nullable String consentPage;

  /**
   * Constructs an {@code OAuth2AuthorizationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OAuth2AuthorizationEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_AUTHORIZATION_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OAuth2AuthorizationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   * @param authorizationEndpointUri the endpoint {@code URI} for authorization requests
   */
  public OAuth2AuthorizationEndpointFilter(AuthenticationManager authenticationManager,
          String authorizationEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(authorizationEndpointUri, "authorizationEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.authorizationEndpointMatcher = createDefaultRequestMatcher(authorizationEndpointUri);
    // @formatter:off
		this.authenticationConverter = new DelegatingAuthenticationConverter(
				Arrays.asList(
						new OAuth2AuthorizationCodeRequestAuthenticationConverter(),
						new OAuth2AuthorizationConsentAuthenticationConverter()));
		// @formatter:on
  }

  private static RequestMatcher createDefaultRequestMatcher(String authorizationEndpointUri) {
    RequestMatcher authorizationRequestGetMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, authorizationEndpointUri);
    RequestMatcher authorizationRequestPostMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, authorizationEndpointUri);
    RequestMatcher authorizationConsentMatcher = createAuthorizationConsentMatcher(authorizationEndpointUri);
    RequestMatcher authorizationRequestMatcher = new OrRequestMatcher(authorizationRequestGetMatcher,
            new AndRequestMatcher(authorizationRequestPostMatcher,
                    new NegatedRequestMatcher(authorizationConsentMatcher)));
    return new OrRequestMatcher(authorizationRequestMatcher, authorizationConsentMatcher);
  }

  private static RequestMatcher createAuthorizationConsentMatcher(String authorizationEndpointUri) {
    final RequestMatcher authorizationConsentPostMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.POST, authorizationEndpointUri);
    return (request) -> authorizationConsentPostMatcher.matches(request)
            && request.getParameter(OAuth2ParameterNames.RESPONSE_TYPE) == null
            && request.getParameter(OAuth2ParameterNames.REQUEST_URI) == null
            && request.getParameter(OAuth2ParameterNames.REDIRECT_URI) == null
            && request.getParameter(PkceParameterNames.CODE_CHALLENGE) == null
            && request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD) == null;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (!this.authorizationEndpointMatcher.matches(request)) {
      chain.doFilter(request);
      return;
    }

    try {
      // Get the pre-validated authorization code request (if available),
      // which was set by OAuth2AuthorizationCodeRequestValidatingFilter
      Authentication authentication = (Authentication) request.getAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName());
      if (authentication == null) {
        authentication = this.authenticationConverter.convert(request);
        if (authentication instanceof AbstractAuthenticationToken authenticationToken) {
          authenticationToken.setDetails(this.authenticationDetailsSource.buildDetails(request));
        }
      }
      Assert.notNull(authentication, "authentication is required");
      Authentication authenticationResult = this.authenticationManager.authenticate(authentication);

      if (authenticationResult instanceof OAuth2AuthorizationConsentAuthenticationToken authorizationConsentAuthenticationToken) {
        if (this.logger.isTraceEnabled()) {
          this.logger.trace("Authorization consent is required");
        }
        sendAuthorizationConsent(request, (OAuth2AuthorizationCodeRequestAuthenticationToken) authentication,
                authorizationConsentAuthenticationToken);
        return;
      }

      this.sessionAuthenticationStrategy.onAuthentication(authenticationResult, request);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, authenticationResult);

    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Authorization request failed: {}", ex.getError(), ex);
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
   * Sets the {@link AuthenticationConverter} used when attempting to extract an
   * Authorization Request (or Consent) from {@link ServerHttpExchange} to an instance
   * of {@link OAuth2AuthorizationCodeRequestAuthenticationToken} or
   * {@link OAuth2AuthorizationConsentAuthenticationToken} used for authenticating the
   * request.
   *
   * @param authenticationConverter the {@link AuthenticationConverter} used when
   * attempting to extract an Authorization Request (or Consent) from
   * {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OAuth2AuthorizationCodeRequestAuthenticationToken} and returning the
   * {@link OAuth2AuthorizationResponse Authorization Response}.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OAuth2AuthorizationCodeRequestAuthenticationToken}
   */
  public void setAuthenticationSuccessHandler(AuthenticationSuccessHandler authenticationSuccessHandler) {
    Assert.notNull(authenticationSuccessHandler, "authenticationSuccessHandler is required");
    this.authenticationSuccessHandler = authenticationSuccessHandler;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} used for handling an
   * {@link OAuth2AuthorizationCodeRequestAuthenticationException} and returning the
   * {@link OAuth2Error Error Response}.
   *
   * @param authenticationFailureHandler the {@link AuthenticationFailureHandler} used
   * for handling an {@link OAuth2AuthorizationCodeRequestAuthenticationException}
   */
  public void setAuthenticationFailureHandler(AuthenticationFailureHandler authenticationFailureHandler) {
    Assert.notNull(authenticationFailureHandler, "authenticationFailureHandler is required");
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  /**
   * Sets the {@link SessionAuthenticationStrategy} used for handling an
   * {@link OAuth2AuthorizationCodeRequestAuthenticationToken} before calling the
   * {@link AuthenticationSuccessHandler}. If OpenID Connect is enabled, the default
   * implementation tracks OpenID Connect sessions using a {@link SessionRegistry}.
   *
   * @param sessionAuthenticationStrategy the {@link SessionAuthenticationStrategy} used
   * for handling an {@link OAuth2AuthorizationCodeRequestAuthenticationToken}
   */
  public void setSessionAuthenticationStrategy(SessionAuthenticationStrategy sessionAuthenticationStrategy) {
    Assert.notNull(sessionAuthenticationStrategy, "sessionAuthenticationStrategy is required");
    this.sessionAuthenticationStrategy = sessionAuthenticationStrategy;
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
          OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication,
          OAuth2AuthorizationConsentAuthenticationToken authorizationConsentAuthentication) throws IOException {

    String clientId = authorizationConsentAuthentication.getClientId();
    Authentication principal = (Authentication) authorizationConsentAuthentication.getPrincipal();
    Set<String> authorizedScopes = authorizationConsentAuthentication.getScopes();
    String state = authorizationConsentAuthentication.getState();

    Set<String> requestedScopes;
    String requestUri = (String) authorizationCodeRequestAuthentication.getAdditionalParameters()
            .get(OAuth2ParameterNames.REQUEST_URI);
    if (StringUtils.hasText(requestUri)) {
      requestedScopes = (Set<String>) authorizationConsentAuthentication.getAdditionalParameters()
              .get(OAuth2ParameterNames.SCOPE);
    }
    else {
      requestedScopes = authorizationCodeRequestAuthentication.getScopes();
    }
    if (requestedScopes == null) {
      requestedScopes = Collections.emptySet();
    }

    if (hasConsentUri()) {
      String redirectUri = UriComponentsBuilder.forURIString(resolveConsentUri(request))
              .queryParam(OAuth2ParameterNames.SCOPE, String.join(" ", requestedScopes))
              .queryParam(OAuth2ParameterNames.CLIENT_ID, clientId)
              .queryParam(OAuth2ParameterNames.STATE, state)
              .toUriString();
      this.redirectStrategy.sendRedirect(request, redirectUri);
    }
    else {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Displaying generated consent screen");
      }
      DefaultConsentPage.displayConsent(request, clientId, principal, requestedScopes, authorizedScopes,
              state, Collections.emptyMap());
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

  private void sendAuthorizationResponse(ServerHttpExchange request, Authentication authentication) throws IOException {

    OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication = (OAuth2AuthorizationCodeRequestAuthenticationToken) authentication;
    String redirectUriForResponse = authorizationCodeRequestAuthentication.getRedirectUri();
    Assert.notNull(redirectUriForResponse, "redirectUri is required");
    OAuth2AuthorizationCode authorizationCode = authorizationCodeRequestAuthentication.getAuthorizationCode();
    Assert.notNull(authorizationCode, "authorizationCode is required");
    UriComponentsBuilder uriBuilder = UriComponentsBuilder.forURIString(redirectUriForResponse)
            .queryParam(OAuth2ParameterNames.CODE, authorizationCode.getTokenValue());
    if (StringUtils.hasText(authorizationCodeRequestAuthentication.getState())) {
      uriBuilder.queryParam(OAuth2ParameterNames.STATE,
              UriUtils.encode(authorizationCodeRequestAuthentication.getState(), StandardCharsets.UTF_8));
    }
    // build(true) -> Components are explicitly encoded
    String redirectUri = uriBuilder.build(true).toUriString();
    this.redirectStrategy.sendRedirect(request, redirectUri);
  }

  private void sendErrorResponse(ServerHttpExchange request, AuthenticationException exception) throws IOException {
    OAuth2AuthorizationCodeRequestAuthenticationException authorizationCodeRequestAuthenticationException = (OAuth2AuthorizationCodeRequestAuthenticationException) exception;
    OAuth2Error error = authorizationCodeRequestAuthenticationException.getError();
    OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication = authorizationCodeRequestAuthenticationException
            .getAuthorizationCodeRequestAuthentication();

    if (authorizationCodeRequestAuthentication == null
            || !StringUtils.hasText(authorizationCodeRequestAuthentication.getRedirectUri())) {
      request.sendError(HttpStatus.BAD_REQUEST.value(), error.toString());
      return;
    }

    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Redirecting to client with error");
    }

    UriComponentsBuilder uriBuilder = UriComponentsBuilder
            .forURIString(authorizationCodeRequestAuthentication.getRedirectUri())
            .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
    if (StringUtils.hasText(error.getDescription())) {
      uriBuilder.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION,
              UriUtils.encode(error.getDescription(), StandardCharsets.UTF_8));
    }
    if (StringUtils.hasText(error.getUri())) {
      uriBuilder.queryParam(OAuth2ParameterNames.ERROR_URI,
              UriUtils.encode(error.getUri(), StandardCharsets.UTF_8));
    }
    if (StringUtils.hasText(authorizationCodeRequestAuthentication.getState())) {
      uriBuilder.queryParam(OAuth2ParameterNames.STATE,
              UriUtils.encode(authorizationCodeRequestAuthentication.getState(), StandardCharsets.UTF_8));
    }
    // build(true) -> Components are explicitly encoded
    String redirectUri = uriBuilder.build(true).toUriString();
    this.redirectStrategy.sendRedirect(request, redirectUri);
  }

  Filter createAuthorizationCodeRequestValidatingFilter(RegisteredClientRepository registeredClientRepository,
          Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authenticationValidator) {
    return new OAuth2AuthorizationCodeRequestValidatingFilter(registeredClientRepository, authenticationValidator);
  }

  /**
   * A {@code Filter} that is applied before {@code OAuth2AuthorizationEndpointFilter}
   * and handles the pre-validation of an OAuth 2.0 Authorization Code Request.
   */
  private final class OAuth2AuthorizationCodeRequestValidatingFilter extends GenericFilterBean {

    private final RegisteredClientRepository registeredClientRepository;

    private final Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authenticationValidator;

    private final Field setValidatedField;

    private OAuth2AuthorizationCodeRequestValidatingFilter(RegisteredClientRepository registeredClientRepository,
            Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authenticationValidator) {
      Assert.notNull(registeredClientRepository, "registeredClientRepository is required");
      Assert.notNull(authenticationValidator, "authenticationValidator is required");
      this.registeredClientRepository = registeredClientRepository;
      this.authenticationValidator = authenticationValidator;
      Field validatedField = ReflectionUtils.findField(OAuth2AuthorizationCodeRequestAuthenticationToken.class,
              "validated");
      Assert.notNull(validatedField,
              "OAuth2AuthorizationCodeRequestAuthenticationToken.validated field cannot be resolved");
      this.setValidatedField = validatedField;
      ReflectionUtils.makeAccessible(this.setValidatedField);
    }

    @Override
    public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
      if (!OAuth2AuthorizationEndpointFilter.this.authorizationEndpointMatcher.matches(request)) {
        chain.doFilter(request);
        return;
      }

      try {
        Authentication authentication = OAuth2AuthorizationEndpointFilter.this.authenticationConverter
                .convert(request);
        if (!(authentication instanceof OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication)) {
          chain.doFilter(request);
          return;
        }

        String requestUri = (String) authorizationCodeRequestAuthentication.getAdditionalParameters()
                .get(OAuth2ParameterNames.REQUEST_URI);
        if (StringUtils.hasText(requestUri)) {
          chain.doFilter(request);
          return;
        }

        authorizationCodeRequestAuthentication.setDetails(
                OAuth2AuthorizationEndpointFilter.this.authenticationDetailsSource.buildDetails(request));

        RegisteredClient registeredClient = this.registeredClientRepository
                .findByClientId(authorizationCodeRequestAuthentication.getClientId());
        if (registeredClient == null) {
          String redirectUri = null; // Prevent redirect
          OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthenticationResult = new OAuth2AuthorizationCodeRequestAuthenticationToken(
                  authorizationCodeRequestAuthentication.getAuthorizationUri(),
                  authorizationCodeRequestAuthentication.getClientId(),
                  (Authentication) authorizationCodeRequestAuthentication.getPrincipal(), redirectUri,
                  authorizationCodeRequestAuthentication.getState(),
                  authorizationCodeRequestAuthentication.getScopes(),
                  authorizationCodeRequestAuthentication.getAdditionalParameters());

          OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
                  "OAuth 2.0 Parameter: " + OAuth2ParameterNames.CLIENT_ID,
                  "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1");
          throw new OAuth2AuthorizationCodeRequestAuthenticationException(error,
                  authorizationCodeRequestAuthenticationResult);
        }

        OAuth2AuthorizationCodeRequestAuthenticationContext authenticationContext = OAuth2AuthorizationCodeRequestAuthenticationContext
                .with(authorizationCodeRequestAuthentication)
                .registeredClient(registeredClient)
                .build();

        this.authenticationValidator.accept(authenticationContext);

        ReflectionUtils.setField(this.setValidatedField, authorizationCodeRequestAuthentication, true);

        // Set the validated authorization code request as a request
        // attribute
        // to be used upstream by OAuth2AuthorizationEndpointFilter
        request.setAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName(),
                authorizationCodeRequestAuthentication);

        chain.doFilter(request);
      }
      catch (OAuth2AuthenticationException ex) {
        if (this.logger.isTraceEnabled()) {
          this.logger.trace("Authorization request failed: {}", ex.getError(), ex);
        }
        OAuth2AuthorizationEndpointFilter.this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
      }
      finally {
        request.removeAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName());
      }
    }

  }

}

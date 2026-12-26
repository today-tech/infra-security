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

package infra.security.oauth2.server.authorization.oidc.web;

import java.io.IOException;

import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.http.converter.HttpMessageConverter;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContextHolder;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import infra.security.oauth2.server.authorization.oidc.OidcClientRegistration;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientConfigurationAuthenticationProvider;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientRegistrationAuthenticationProvider;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.http.converter.OidcClientRegistrationHttpMessageConverter;
import infra.security.oauth2.server.authorization.oidc.web.authentication.OidcClientRegistrationAuthenticationConverter;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.matcher.AndRequestMatcher;
import infra.security.web.util.matcher.OrRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * A {@code Filter} that processes OpenID Connect 1.0 Dynamic Client Registration (and
 * Client Read) Requests.
 *
 * @author Ovidiu Popa
 * @author Joe Grandja
 * @author Daniel Garnier-Moiroux
 * @see OidcClientRegistration
 * @see OidcClientRegistrationAuthenticationConverter
 * @see OidcClientRegistrationAuthenticationProvider
 * @see OidcClientConfigurationAuthenticationProvider
 * @see <a href=
 * "https://openid.net/specs/openid-connect-registration-1_0.html#ClientRegistration">3.
 * Client Registration Endpoint</a>
 * @see <a href=
 * "https://openid.net/specs/openid-connect-registration-1_0.html#ClientConfigurationEndpoint">4.
 * Client Configuration Endpoint</a>
 */
public final class OidcClientRegistrationEndpointFilter extends GenericFilterBean {

  /**
   * The default endpoint {@code URI} for OpenID Client Registration requests.
   */
  private static final String DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI = "/connect/register";

  private final AuthenticationManager authenticationManager;

  private final RequestMatcher clientRegistrationEndpointMatcher;

  private final HttpMessageConverter<OidcClientRegistration> clientRegistrationHttpMessageConverter = new OidcClientRegistrationHttpMessageConverter();

  private final HttpMessageConverter<OAuth2Error> errorHttpResponseConverter = new OAuth2ErrorHttpMessageConverter();

  private AuthenticationConverter authenticationConverter = new OidcClientRegistrationAuthenticationConverter();

  private AuthenticationSuccessHandler authenticationSuccessHandler = this::sendClientRegistrationResponse;

  private AuthenticationFailureHandler authenticationFailureHandler = this::sendErrorResponse;

  /**
   * Constructs an {@code OidcClientRegistrationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   */
  public OidcClientRegistrationEndpointFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, DEFAULT_OIDC_CLIENT_REGISTRATION_ENDPOINT_URI);
  }

  /**
   * Constructs an {@code OidcClientRegistrationEndpointFilter} using the provided
   * parameters.
   *
   * @param authenticationManager the authentication manager
   * @param clientRegistrationEndpointUri the endpoint {@code URI} for OpenID Client
   * Registration requests
   */
  public OidcClientRegistrationEndpointFilter(AuthenticationManager authenticationManager,
          String clientRegistrationEndpointUri) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.hasText(clientRegistrationEndpointUri, "clientRegistrationEndpointUri cannot be empty");
    this.authenticationManager = authenticationManager;
    this.clientRegistrationEndpointMatcher = new OrRequestMatcher(
            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, clientRegistrationEndpointUri),
            createClientConfigurationMatcher(clientRegistrationEndpointUri));
  }

  private static RequestMatcher createClientConfigurationMatcher(String clientRegistrationEndpointUri) {
    RequestMatcher clientConfigurationGetMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, clientRegistrationEndpointUri);

    RequestMatcher clientIdMatcher = (request) -> {
      String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
      return StringUtils.hasText(clientId);
    };

    return new AndRequestMatcher(clientConfigurationGetMatcher, clientIdMatcher);
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    if (!this.clientRegistrationEndpointMatcher.matches(request)) {
      filterChain.doFilter(request);
      return;
    }

    try {
      Authentication clientRegistrationAuthentication = this.authenticationConverter.convert(request);
      Assert.notNull(clientRegistrationAuthentication, "clientRegistrationAuthentication is required");

      Authentication clientRegistrationAuthenticationResult = this.authenticationManager.authenticate(clientRegistrationAuthentication);

      this.authenticationSuccessHandler.onAuthenticationSuccess(request, clientRegistrationAuthenticationResult);
    }
    catch (OAuth2AuthenticationException ex) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Client registration request failed: {}", ex.getError(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, ex);
    }
    catch (Exception ex) {
      OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "OpenID Connect 1.0 Client Registration Error: " + ex.getMessage(),
              "https://openid.net/specs/openid-connect-registration-1_0.html#RegistrationError");
      if (this.logger.isTraceEnabled()) {
        this.logger.trace(error.getDescription(), ex);
      }
      this.authenticationFailureHandler.onAuthenticationFailure(request, new OAuth2AuthenticationException(error));
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  /**
   * Sets the {@link AuthenticationConverter} used when attempting to extract a Client
   * Registration Request from {@link ServerHttpExchange} to an instance of
   * {@link OidcClientRegistrationAuthenticationToken} used for authenticating the
   * request.
   *
   * @param authenticationConverter an {@link AuthenticationConverter} used when
   * attempting to extract a Client Registration Request from {@link ServerHttpExchange}
   */
  public void setAuthenticationConverter(AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Sets the {@link AuthenticationSuccessHandler} used for handling an
   * {@link OidcClientRegistrationAuthenticationToken} and returning the
   * {@link OidcClientRegistration Client Registration Response}.
   *
   * @param authenticationSuccessHandler the {@link AuthenticationSuccessHandler} used
   * for handling an {@link OidcClientRegistrationAuthenticationToken}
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

  private void sendClientRegistrationResponse(ServerHttpExchange request, Authentication authentication) throws IOException {
    OidcClientRegistration clientRegistration = ((OidcClientRegistrationAuthenticationToken) authentication).getClientRegistration();
    Assert.notNull(clientRegistration, "clientRegistration is required");
    if (HttpMethod.POST == request.getMethod()) {
      request.setStatus(HttpStatus.CREATED);
    }
    else {
      request.setStatus(HttpStatus.OK);
    }
    this.clientRegistrationHttpMessageConverter.write(clientRegistration, null, request.asHttpOutputMessage());
  }

  private void sendErrorResponse(ServerHttpExchange request, AuthenticationException authenticationException) throws IOException {
    OAuth2Error error = ((OAuth2AuthenticationException) authenticationException).getError();
    HttpStatus httpStatus = switch (error.getErrorCode()) {
      case OAuth2ErrorCodes.INVALID_TOKEN, OAuth2ErrorCodes.INVALID_CLIENT -> HttpStatus.UNAUTHORIZED;
      case OAuth2ErrorCodes.INSUFFICIENT_SCOPE -> HttpStatus.FORBIDDEN;
      default -> HttpStatus.BAD_REQUEST;
    };
    request.setStatus(httpStatus);
    this.errorHttpResponseConverter.write(error, null, request.asHttpOutputMessage());
  }

}

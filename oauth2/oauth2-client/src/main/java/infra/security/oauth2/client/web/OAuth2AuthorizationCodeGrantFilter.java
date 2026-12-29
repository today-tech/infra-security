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

package infra.security.oauth2.client.web;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import infra.security.oauth2.client.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * A {@code Filter} for the OAuth 2.0 Authorization Code Grant, which handles the
 * processing of the OAuth 2.0 Authorization Response.
 *
 * <p>
 * The OAuth 2.0 Authorization Response is processed as follows:
 *
 * <ul>
 * <li>Assuming the End-User (Resource Owner) has granted access to the Client, the
 * Authorization Server will append the {@link OAuth2ParameterNames#CODE code} and
 * {@link OAuth2ParameterNames#STATE state} parameters to the
 * {@link OAuth2ParameterNames#REDIRECT_URI redirect_uri} (provided in the Authorization
 * Request) and redirect the End-User's user-agent back to this {@code Filter} (the
 * Client).</li>
 * <li>This {@code Filter} will then create an
 * {@link OAuth2AuthorizationCodeAuthenticationToken} with the
 * {@link OAuth2ParameterNames#CODE code} received and delegate it to the
 * {@link AuthenticationManager} to authenticate.</li>
 * <li>Upon a successful authentication, an {@link OAuth2AuthorizedClient Authorized
 * Client} is created by associating the
 * {@link OAuth2AuthorizationCodeAuthenticationToken#getClientRegistration() client} to
 * the {@link OAuth2AuthorizationCodeAuthenticationToken#getAccessToken() access token}
 * and current {@code Principal} and saving it via the
 * {@link OAuth2AuthorizedClientRepository}.</li>
 * </ul>
 *
 * @author Joe Grandja
 * @author Parikshit Dutta
 * @see OAuth2AuthorizationCodeAuthenticationToken
 * @see OAuth2AuthorizationCodeAuthenticationProvider
 * @see OAuth2AuthorizationRequest
 * @see OAuth2AuthorizationResponse
 * @see AuthorizationRequestRepository
 * @see OAuth2AuthorizationRequestRedirectFilter
 * @see ClientRegistrationRepository
 * @see OAuth2AuthorizedClient
 * @see OAuth2AuthorizedClientRepository
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-4.1">Section
 * 4.1 Authorization Code Grant</a>
 * @see <a target="_blank" href=
 * "https://tools.ietf.org/html/rfc6749#section-4.1.2">Section 4.1.2 Authorization
 * Response</a>
 */
public class OAuth2AuthorizationCodeGrantFilter implements Filter {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private final ClientRegistrationRepository clientRegistrationRepository;

  private final OAuth2AuthorizedClientRepository authorizedClientRepository;

  private final AuthenticationManager authenticationManager;

  private AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();

  private final AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private RequestCache requestCache = new HttpSessionRequestCache();

  /**
   * Constructs an {@code OAuth2AuthorizationCodeGrantFilter} using the provided
   * parameters.
   *
   * @param clientRegistrationRepository the repository of client registrations
   * @param authorizedClientRepository the authorized client repository
   * @param authenticationManager the authentication manager
   */
  public OAuth2AuthorizationCodeGrantFilter(ClientRegistrationRepository clientRegistrationRepository,
          OAuth2AuthorizedClientRepository authorizedClientRepository, AuthenticationManager authenticationManager) {
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    Assert.notNull(authorizedClientRepository, "authorizedClientRepository is required");
    Assert.notNull(authenticationManager, "authenticationManager is required");
    this.clientRegistrationRepository = clientRegistrationRepository;
    this.authorizedClientRepository = authorizedClientRepository;
    this.authenticationManager = authenticationManager;
  }

  /**
   * Sets the repository for stored {@link OAuth2AuthorizationRequest}'s.
   *
   * @param authorizationRequestRepository the repository for stored
   * {@link OAuth2AuthorizationRequest}'s
   */
  public final void setAuthorizationRequestRepository(AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository) {
    Assert.notNull(authorizationRequestRepository, "authorizationRequestRepository is required");
    this.authorizationRequestRepository = authorizationRequestRepository;
  }

  /**
   * Sets the {@link RequestCache} used for loading a previously saved request (if
   * available) and replaying it after completing the processing of the OAuth 2.0
   * Authorization Response.
   *
   * @param requestCache the cache used for loading a previously saved request (if
   * available)
   */
  public final void setRequestCache(RequestCache requestCache) {
    Assert.notNull(requestCache, "requestCache is required");
    this.requestCache = requestCache;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (matchesAuthorizationResponse(request)) {
      processAuthorizationResponse(request);
      return;
    }
    chain.doFilter(request);
  }

  private boolean matchesAuthorizationResponse(ServerHttpExchange request) {
    MultiValueMap<String, String> params = request.getParameters();
    if (!OAuth2AuthorizationResponseUtils.isAuthorizationResponse(params)) {
      return false;
    }
    OAuth2AuthorizationRequest authorizationRequest = this.authorizationRequestRepository.loadAuthorizationRequest(request);
    if (authorizationRequest == null) {
      return false;
    }
    Assert.notNull(authorizationRequest.getRedirectUri(), "redirectUri is required");
    UriComponents requestUri = UriComponentsBuilder.forURIString(UrlUtils.buildFullRequestUrl(request)).build();
    UriComponents redirectUri = UriComponentsBuilder.forURIString(authorizationRequest.getRedirectUri()).build();
    Set<Map.Entry<String, List<String>>> requestUriParameters = new LinkedHashSet<>(
            requestUri.getQueryParams().entrySet());
    Set<Map.Entry<String, List<String>>> redirectUriParameters = new LinkedHashSet<>(
            redirectUri.getQueryParams().entrySet());
    // Remove the additional request parameters (if any) from the authorization
    // response (request)
    // before doing an exact comparison with the authorizationRequest.getRedirectUri()
    // parameters (if any)
    requestUriParameters.retainAll(redirectUriParameters);
    if (Objects.equals(requestUri.getScheme(), redirectUri.getScheme())
            && Objects.equals(requestUri.getUserInfo(), redirectUri.getUserInfo())
            && Objects.equals(requestUri.getHost(), redirectUri.getHost())
            && Objects.equals(requestUri.getPort(), redirectUri.getPort())
            && Objects.equals(requestUri.getPath(), redirectUri.getPath())
            && Objects.equals(requestUriParameters.toString(), redirectUriParameters.toString())) {
      return true;
    }
    return false;
  }

  private void processAuthorizationResponse(ServerHttpExchange request)
          throws IOException {
    OAuth2AuthorizationRequest authorizationRequest = this.authorizationRequestRepository.removeAuthorizationRequest(request);
    Assert.notNull(authorizationRequest, "authorizationRequest is required");
    String registrationId = authorizationRequest.getAttribute(OAuth2ParameterNames.REGISTRATION_ID);
    Assert.hasText(registrationId, "registrationId cannot be empty");
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId(registrationId);
    Assert.notNull(clientRegistration, "Client registration not found with id: " + registrationId);
    MultiValueMap<String, String> params = request.getParameters();
    String redirectUri = UrlUtils.buildFullRequestUrl(request);
    OAuth2AuthorizationResponse authorizationResponse = OAuth2AuthorizationResponseUtils.convert(params,
            redirectUri);
    OAuth2AuthorizationCodeAuthenticationToken authenticationRequest = new OAuth2AuthorizationCodeAuthenticationToken(
            clientRegistration, new OAuth2AuthorizationExchange(authorizationRequest, authorizationResponse));
    authenticationRequest.setDetails(this.authenticationDetailsSource.buildDetails(request));
    OAuth2AuthorizationCodeAuthenticationToken authenticationResult;
    try {
      authenticationResult = (OAuth2AuthorizationCodeAuthenticationToken) this.authenticationManager
              .authenticate(authenticationRequest);
    }
    catch (OAuth2AuthorizationException ex) {
      OAuth2Error error = ex.getError();
      String errorRedirectUri = authorizationRequest.getRedirectUri();
      Assert.hasText(errorRedirectUri, "redirectUri cannot be empty");
      UriComponentsBuilder uriBuilder = UriComponentsBuilder.forURIString(errorRedirectUri)
              .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
      if (StringUtils.isNotEmpty(error.getDescription())) {
        uriBuilder.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION, error.getDescription());
      }
      if (StringUtils.isNotEmpty(error.getUri())) {
        uriBuilder.queryParam(OAuth2ParameterNames.ERROR_URI, error.getUri());
      }
      this.redirectStrategy.sendRedirect(request, uriBuilder.build().encode().toString());
      return;
    }
    Authentication currentAuthentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    String principalName = (currentAuthentication != null) ? currentAuthentication.getName() : "anonymousUser";
    Authentication principal = (currentAuthentication != null) ? currentAuthentication
            : new AnonymousAuthenticationToken("anonymous", principalName,
                    AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    Assert.notNull(authenticationResult.getAccessToken(), "accessToken is required");
    OAuth2AuthorizedClient authorizedClient = new OAuth2AuthorizedClient(
            authenticationResult.getClientRegistration(), principalName, authenticationResult.getAccessToken(),
            authenticationResult.getRefreshToken());
    this.authorizedClientRepository.saveAuthorizedClient(authorizedClient, principal, request);
    String redirectUrl = authorizationRequest.getRedirectUri();
    SavedRequest savedRequest = this.requestCache.getRequest(request);
    if (savedRequest != null) {
      redirectUrl = savedRequest.getRedirectUrl();
      this.requestCache.removeRequest(request);
    }
    Assert.hasText(redirectUrl, "redirectUrl cannot be empty");
    this.redirectStrategy.sendRedirect(request, redirectUrl);
  }

}

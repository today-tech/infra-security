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

package infra.security.cas.web;

import org.apereo.cas.client.proxy.ProxyGrantingTicketStorage;
import org.apereo.cas.client.validation.TicketValidator;
import org.jspecify.annotations.Nullable;

import java.io.IOException;

import infra.util.Assert;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import infra.security.cas.ServiceProperties;
import infra.security.cas.authentication.CasServiceTicketAuthenticationToken;
import infra.security.cas.authentication.ServiceAuthenticationDetails;
import infra.security.cas.util.WebUtils;
import infra.security.cas.web.authentication.ServiceAuthenticationDetailsSource;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.util.StringUtils;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Processes a CAS service ticket, obtains proxy granting tickets, and processes proxy
 * tickets.
 * <h2>Service Tickets</h2>
 * <p>
 * A service ticket consists of an opaque ticket string. It arrives at this filter by the
 * user's browser successfully authenticating using CAS, and then receiving an HTTP
 * redirect to a <code>service</code>. The opaque ticket string is presented in the
 * <code>ticket</code> request parameter.
 * <p>
 * This filter monitors the <code>service</code> URL so that it can receive the service
 * ticket and process it. By default, this filter processes the URL <tt>/login/cas</tt>.
 * When processing this URL, the value of {@link ServiceProperties#getService()} is used
 * as the <tt>service</tt> when validating the <code>ticket</code>. This means that it is
 * important that {@link ServiceProperties#getService()} specifies the same value as the
 * <tt>filterProcessesUrl</tt>.
 * <p>
 * Processing the service ticket involves creating a
 * <code>CasServiceTicketAuthenticationToken</code> which uses
 * {@link CasServiceTicketAuthenticationToken#CAS_STATEFUL_IDENTIFIER} for the
 * <code>principal</code> and the opaque ticket string as the <code>credentials</code>.
 * <h2>Obtaining Proxy Granting Tickets</h2>
 * <p>
 * If specified, the filter can also monitor the <code>proxyReceptorUrl</code>. The filter
 * will respond to the requests matching this url so that the CAS Server can provide a PGT
 * to the filter. Note that in addition to the <code>proxyReceptorUrl</code> a non-null
 * <code>proxyGrantingTicketStorage</code> must be provided in order for the filter to
 * respond to proxy receptor requests. By configuring a shared
 * {@link ProxyGrantingTicketStorage} between the {@link TicketValidator} and the
 * <code>CasAuthenticationFilter</code>, one can have the
 * <code>CasAuthenticationFilter</code> handling the proxying requirements for CAS.
 * <h2>Proxy Tickets</h2>
 * <p>
 * The filter can process tickets present on any url. This is useful when one wants to
 * process proxy tickets. In order for proxy tickets to get processed,
 * {@link ServiceProperties#isAuthenticateAllArtifacts()} must return <code>true</code>.
 * Additionally, if the request is already authenticated, authentication will <b>not</b>
 * occur. Last, {@link AuthenticationDetailsSource#buildDetails(Object)} must return a
 * {@link ServiceAuthenticationDetails}. This can be accomplished using the
 * {@link ServiceAuthenticationDetailsSource}. In this case,
 * {@link ServiceAuthenticationDetails#getServiceUrl()} will be used for the service url.
 * <p>
 * Processing the proxy ticket involves creating a
 * <code>CasServiceTicketAuthenticationToken</code> which uses
 * {@link CasServiceTicketAuthenticationToken#CAS_STATELESS_IDENTIFIER} for the
 * <code>principal</code> and the opaque ticket string as the <code>credentials</code>.
 * When a proxy ticket is successfully authenticated, the FilterChain continues and the
 * <code>authenticationSuccessHandler</code> is not used.
 * <h2>Notes about the <code>AuthenticationManager</code></h2>
 * <p>
 * The configured <code>AuthenticationManager</code> is expected to provide a provider
 * that can recognise <code>CasServiceTicketAuthenticationToken</code>s containing this
 * special <code>principal</code> name, and process them accordingly by validation with
 * the CAS server. Additionally, it should be capable of using the result of
 * {@link ServiceAuthenticationDetails#getServiceUrl()} as the service when validating the
 * ticket.
 *
 * @author Ben Alex
 * @author Rob Winch
 */
public class CasAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

  /**
   * The last portion of the receptor url, i.e. /proxy/receptor
   */
  private @Nullable RequestMatcher proxyReceptorMatcher;

  /**
   * The backing storage to store ProxyGrantingTicket requests.
   */
  private @Nullable ProxyGrantingTicketStorage proxyGrantingTicketStorage;

  private String artifactParameter = ServiceProperties.DEFAULT_CAS_ARTIFACT_PARAMETER;

  private boolean authenticateAllArtifacts;

  private AuthenticationFailureHandler proxyFailureHandler = new SimpleUrlAuthenticationFailureHandler();

  private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

  private RequestCache requestCache = new HttpSessionRequestCache();

  private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

  public CasAuthenticationFilter() {
    super("/login/cas");
    RequestMatcher processUri = pathPattern("/login/cas");
    setRequiresAuthenticationRequestMatcher(processUri);
    setAuthenticationFailureHandler(new SimpleUrlAuthenticationFailureHandler());
    setSecurityContextRepository(this.securityContextRepository);
  }

  @Override
  protected final void successfulAuthentication(ServerHttpExchange request, FilterChain chain, Authentication authResult) throws Exception {
    boolean continueFilterChain = proxyTicketRequest(serviceTicketRequest(request), request);
    if (!continueFilterChain) {
      super.successfulAuthentication(request, chain, authResult);
      return;
    }
    this.logger.debug("Authentication success. Updating SecurityContextHolder to contain: {}", authResult);

    SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
    context.setAuthentication(authResult);
    this.securityContextHolderStrategy.setContext(context);
    this.securityContextRepository.saveContext(context, request);
    if (this.eventPublisher != null) {
      this.eventPublisher.publishEvent(new InteractiveAuthenticationSuccessEvent(authResult, this.getClass()));
    }
    chain.doFilter(request);
  }

  @Override
  public @Nullable Authentication attemptAuthentication(ServerHttpExchange request) throws AuthenticationException, IOException {
    // if the request is a proxy request process it and return null to indicate the
    // request has been processed
    if (proxyReceptorRequest(request)) {
      this.logger.debug("Responding to proxy receptor request");
      WebUtils.readAndRespondToProxyReceptorRequest(request, this.proxyGrantingTicketStorage);
      return null;
    }
    String serviceTicket = obtainArtifact(request);
    if (!StringUtils.hasText(serviceTicket)) {
      Session session = request.getSession(false);
      if (session != null && session
              .getAttribute(CasGatewayAuthenticationRedirectFilter.CAS_GATEWAY_AUTHENTICATION_ATTR) != null) {
        this.logger.debug("Failed authentication response from CAS gateway request");
        session.removeAttribute(CasGatewayAuthenticationRedirectFilter.CAS_GATEWAY_AUTHENTICATION_ATTR);
        SavedRequest savedRequest = this.requestCache.getRequest(request);
        if (savedRequest != null) {
          String redirectUrl = savedRequest.getRedirectUrl();
          this.logger.debug("Redirecting to: {}", redirectUrl);
          this.requestCache.removeRequest(request);
          this.redirectStrategy.sendRedirect(request, redirectUrl);
          return null;
        }
      }

      this.logger.debug("Failed to obtain an artifact (cas ticket)");
      serviceTicket = "";
    }
    boolean serviceTicketRequest = serviceTicketRequest(request);
    CasServiceTicketAuthenticationToken authRequest = serviceTicketRequest
            ? CasServiceTicketAuthenticationToken.stateful(serviceTicket)
            : CasServiceTicketAuthenticationToken.stateless(serviceTicket);
    authRequest.setDetails(this.authenticationDetailsSource.buildDetails(request));
    return this.getAuthenticationManager().authenticate(authRequest);
  }

  /**
   * If present, gets the artifact (CAS ticket) from the {@link ServerHttpExchange}.
   *
   * @return if present the artifact from the {@link ServerHttpExchange}, else null
   */
  protected String obtainArtifact(ServerHttpExchange request) {
    return request.getParameter(this.artifactParameter);
  }

  /**
   * Overridden to provide proxying capabilities.
   */
  @Override
  protected boolean requiresAuthentication(ServerHttpExchange request) {
    final boolean serviceTicketRequest = serviceTicketRequest(request);
    final boolean result = serviceTicketRequest || proxyReceptorRequest(request)
            || (proxyTicketRequest(serviceTicketRequest, request));
    if (this.logger.isDebugEnabled()) {
      this.logger.debug("requiresAuthentication = " + result);
    }
    return result;
  }

  /**
   * Sets the {@link AuthenticationFailureHandler} for proxy requests.
   */
  public final void setProxyAuthenticationFailureHandler(AuthenticationFailureHandler proxyFailureHandler) {
    Assert.notNull(proxyFailureHandler, "proxyFailureHandler is required");
    this.proxyFailureHandler = proxyFailureHandler;
  }

  /**
   * Wraps the {@link AuthenticationFailureHandler} to distinguish between handling
   * proxy ticket authentication failures and service ticket failures.
   */
  @Override
  public final void setAuthenticationFailureHandler(AuthenticationFailureHandler failureHandler) {
    super.setAuthenticationFailureHandler(new CasAuthenticationFailureHandler(failureHandler));
  }

  /**
   * Use this {@code RequestMatcher} to match proxy receptor requests. Without setting
   * this matcher, {@link CasAuthenticationFilter} will not capture any proxy receptor
   * requests.
   *
   * @param proxyReceptorMatcher the {@link RequestMatcher} to use
   */
  public final void setProxyReceptorMatcher(RequestMatcher proxyReceptorMatcher) {
    Assert.notNull(proxyReceptorMatcher, "proxyReceptorMatcher is required");
    this.proxyReceptorMatcher = proxyReceptorMatcher;
  }

  public final void setProxyReceptorUrl(final String proxyReceptorUrl) {
    this.proxyReceptorMatcher = pathPattern(proxyReceptorUrl);
  }

  public final void setProxyGrantingTicketStorage(final ProxyGrantingTicketStorage proxyGrantingTicketStorage) {
    this.proxyGrantingTicketStorage = proxyGrantingTicketStorage;
  }

  public final void setServiceProperties(final ServiceProperties serviceProperties) {
    this.artifactParameter = serviceProperties.getArtifactParameter();
    this.authenticateAllArtifacts = serviceProperties.isAuthenticateAllArtifacts();
  }

  @Override
  public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    super.setSecurityContextRepository(securityContextRepository);
    this.securityContextRepository = securityContextRepository;
  }

  @Override
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    super.setSecurityContextHolderStrategy(securityContextHolderStrategy);
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  /**
   * Set the {@link RedirectStrategy} used to redirect to the saved request if there is
   * one saved. Defaults to {@link DefaultRedirectStrategy}.
   *
   * @param redirectStrategy the redirect strategy to use
   */
  public final void setRedirectStrategy(RedirectStrategy redirectStrategy) {
    Assert.notNull(redirectStrategy, "redirectStrategy is required");
    this.redirectStrategy = redirectStrategy;
  }

  /**
   * The {@link RequestCache} used to retrieve the saved request in failed gateway
   * authentication scenarios.
   *
   * @param requestCache the request cache to use
   */
  public final void setRequestCache(RequestCache requestCache) {
    Assert.notNull(requestCache, "requestCache is required");
    this.requestCache = requestCache;
  }

  /**
   * Indicates if the request is eligible to process a service ticket. This method
   * exists for readability.
   */
  private boolean serviceTicketRequest(ServerHttpExchange request) {
    boolean result = super.requiresAuthentication(request);
    this.logger.debug("serviceTicketRequest = {}", result);
    return result;
  }

  /**
   * Indicates if the request is eligible to process a proxy ticket.
   */
  private boolean proxyTicketRequest(boolean serviceTicketRequest, ServerHttpExchange request) {
    if (serviceTicketRequest) {
      return false;
    }
    boolean result = this.authenticateAllArtifacts && obtainArtifact(request) != null && !authenticated();
    this.logger.debug("proxyTicketRequest = {}", result);
    return result;
  }

  /**
   * Determines if a user is already authenticated.
   */
  private boolean authenticated() {
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    return this.trustResolver.isAuthenticated(authentication);
  }

  /**
   * Indicates if the request is eligible to be processed as the proxy receptor.
   */
  @SuppressWarnings("NullAway") // Dataflow analysis limitation
  private boolean proxyReceptorRequest(ServerHttpExchange request) {
    final boolean result = proxyReceptorConfigured() && this.proxyReceptorMatcher.matches(request);
    this.logger.debug("proxyReceptorRequest = {}", result);
    return result;
  }

  /**
   * Determines if the {@link CasAuthenticationFilter} is configured to handle the proxy
   * receptor requests.
   */
  private boolean proxyReceptorConfigured() {
    final boolean result = this.proxyGrantingTicketStorage != null && this.proxyReceptorMatcher != null;
    this.logger.debug("proxyReceptorConfigured = {}", result);
    return result;
  }

  /**
   * A wrapper for the AuthenticationFailureHandler that will flex the
   * {@link AuthenticationFailureHandler} that is used. The value
   * {@link CasAuthenticationFilter#setProxyAuthenticationFailureHandler(AuthenticationFailureHandler)}
   * will be used for proxy requests that fail. The value
   * {@link CasAuthenticationFilter#setAuthenticationFailureHandler(AuthenticationFailureHandler)}
   * will be used for service tickets that fail.
   */
  private class CasAuthenticationFailureHandler implements AuthenticationFailureHandler {

    private final AuthenticationFailureHandler serviceTicketFailureHandler;

    CasAuthenticationFailureHandler(AuthenticationFailureHandler failureHandler) {
      Assert.notNull(failureHandler, "failureHandler");
      this.serviceTicketFailureHandler = failureHandler;
    }

    @Override
    public void onAuthenticationFailure(ServerHttpExchange request, AuthenticationException exception) throws Exception {
      if (serviceTicketRequest(request)) {
        this.serviceTicketFailureHandler.onAuthenticationFailure(request, exception);
      }
      else {
        CasAuthenticationFilter.this.proxyFailureHandler.onAuthenticationFailure(request, exception);
      }
    }

  }

}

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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.access;

import org.jspecify.annotations.Nullable;

import java.io.IOException;

import infra.context.MessageSource;
import infra.context.MessageSourceAware;
import infra.context.support.MessageSourceAccessor;
import infra.util.Assert;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.authentication.InsufficientAuthenticationException;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.InfraSecurityMessageSource;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.WebAttributes;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.util.ThrowableAnalyzer;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Handles any <code>AccessDeniedException</code> and <code>AuthenticationException</code>
 * thrown within the filter chain.
 * <p>
 * This filter is necessary because it provides the bridge between Java exceptions and
 * HTTP responses. It is solely concerned with maintaining the user interface. This filter
 * does not do any actual security enforcement.
 * <p>
 * If an {@link AuthenticationException} is detected, the filter will launch the
 * <code>authenticationEntryPoint</code>. This allows common handling of authentication
 * failures originating from Web or Method Security.
 * <p>
 * If an {@link AccessDeniedException} is detected, the filter will determine whether or
 * not the user is an anonymous user. If they are an anonymous user, the
 * <code>authenticationEntryPoint</code> will be launched. If they are not an anonymous
 * user, the filter will delegate to the
 * {@link AccessDeniedHandler}. By default the
 * filter will use
 * {@link AccessDeniedHandlerImpl}.
 * <p>
 * To use this filter, it is necessary to specify the following properties:
 * <ul>
 * <li><code>authenticationEntryPoint</code> indicates the handler that should commence
 * the authentication process if an <code>AuthenticationException</code> is detected. Note
 * that this may also switch the current protocol from http to https for an SSL
 * login.</li>
 * <li><tt>requestCache</tt> determines the strategy used to save a request during the
 * authentication process in order that it may be retrieved and reused once the user has
 * authenticated. The default implementation is {@link HttpSessionRequestCache}.</li>
 * </ul>
 *
 * @author Ben Alex
 * @author colin sampaleanu
 */
public class ExceptionTranslationFilter extends GenericFilterBean implements MessageSourceAware {

  private final AuthenticationEntryPoint authenticationEntryPoint;

  private final RequestCache requestCache;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private AccessDeniedHandler accessDeniedHandler = new AccessDeniedHandlerImpl();

  private AuthenticationTrustResolver authenticationTrustResolver = new AuthenticationTrustResolverImpl();

  private ThrowableAnalyzer throwableAnalyzer = new ThrowableAnalyzer();

  protected MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();

  public ExceptionTranslationFilter(AuthenticationEntryPoint authenticationEntryPoint) {
    this(authenticationEntryPoint, new HttpSessionRequestCache());
  }

  public ExceptionTranslationFilter(AuthenticationEntryPoint authenticationEntryPoint, RequestCache requestCache) {
    Assert.notNull(authenticationEntryPoint, "authenticationEntryPoint is required");
    Assert.notNull(requestCache, "requestCache is required");
    this.authenticationEntryPoint = authenticationEntryPoint;
    this.requestCache = requestCache;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.notNull(this.authenticationEntryPoint, "authenticationEntryPoint must be specified");
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    // MVC resolves handler exceptions before control returns to the filter chain.
    Object previous = request.getAttribute(WebAttributes.ACCESS_DENIED_HANDLER);
    AccessDeniedHandler handler = (exchange, denied) -> handleAccessDeniedException(exchange, chain, denied);
    request.setAttribute(WebAttributes.ACCESS_DENIED_HANDLER, handler);
    try {
      chain.doFilter(request);
    }
    catch (IOException ex) {
      throw ex;
    }
    catch (Exception ex) {
      // Try to extract a InfraSecurityException from the stacktrace
      Throwable[] causeChain = this.throwableAnalyzer.determineCauseChain(ex);
      RuntimeException securityException = (AuthenticationException) this.throwableAnalyzer.getFirstThrowableOfType(AuthenticationException.class, causeChain);
      if (securityException == null) {
        securityException = (AccessDeniedException) this.throwableAnalyzer.getFirstThrowableOfType(AccessDeniedException.class, causeChain);
      }
      if (securityException == null) {
        throw ex;
      }
      if (request.isCommitted()) {
        throw new IllegalStateException("Unable to handle the INFRA Security Exception "
                + "because the response is already committed.", ex);
      }
      handleSecurityException(request, chain, securityException);
    }
    finally {
      request.setAttribute(WebAttributes.ACCESS_DENIED_HANDLER, previous);
    }
  }

  public AuthenticationEntryPoint getAuthenticationEntryPoint() {
    return this.authenticationEntryPoint;
  }

  protected AuthenticationTrustResolver getAuthenticationTrustResolver() {
    return this.authenticationTrustResolver;
  }

  private void handleSecurityException(ServerHttpExchange request, FilterChain chain, @Nullable RuntimeException exception) throws Exception {
    if (exception instanceof AuthenticationException) {
      handleAuthenticationException(request, chain, (AuthenticationException) exception);
    }
    else if (exception instanceof AccessDeniedException) {
      handleAccessDeniedException(request, chain, (AccessDeniedException) exception);
    }
  }

  private void handleAuthenticationException(ServerHttpExchange request, FilterChain chain, AuthenticationException exception) throws Exception {
    this.logger.trace("Sending to authentication entry point since authentication failed", exception);
    sendStartAuthentication(request, chain, exception);
  }

  private void handleAccessDeniedException(ServerHttpExchange request, FilterChain chain, AccessDeniedException exception) throws Exception {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    boolean isAnonymous = this.authenticationTrustResolver.isAnonymous(authentication);
    if (isAnonymous || this.authenticationTrustResolver.isRememberMe(authentication)) {
      if (logger.isTraceEnabled()) {
        logger.trace("Sending {} to authentication entry point since access is denied", authentication, exception);
      }
      AuthenticationException ex = new InsufficientAuthenticationException(
              this.messages.getMessage("ExceptionTranslationFilter.insufficientAuthentication",
                      "Full authentication is required to access this resource"), exception);
      ex.setAuthenticationRequest(authentication);
      sendStartAuthentication(request, chain, ex);
    }
    else {
      if (logger.isTraceEnabled()) {
        logger.trace("Sending {} to access denied handler since access is denied", authentication, exception);
      }
      this.accessDeniedHandler.handle(request, exception);
    }
  }

  protected void sendStartAuthentication(ServerHttpExchange request, FilterChain chain, AuthenticationException reason) throws Exception {
    // SEC-112: Clear the SecurityContextHolder's Authentication, as the
    // existing Authentication is no longer considered valid
    SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
    this.securityContextHolderStrategy.setContext(context);
    this.requestCache.saveRequest(request);
    this.authenticationEntryPoint.commence(request, reason);
  }

  public void setAccessDeniedHandler(AccessDeniedHandler accessDeniedHandler) {
    Assert.notNull(accessDeniedHandler, "AccessDeniedHandler required");
    this.accessDeniedHandler = accessDeniedHandler;
  }

  public void setAuthenticationTrustResolver(AuthenticationTrustResolver authenticationTrustResolver) {
    Assert.notNull(authenticationTrustResolver, "authenticationTrustResolver is required");
    this.authenticationTrustResolver = authenticationTrustResolver;
  }

  public void setThrowableAnalyzer(ThrowableAnalyzer throwableAnalyzer) {
    Assert.notNull(throwableAnalyzer, "throwableAnalyzer is required");
    this.throwableAnalyzer = throwableAnalyzer;
  }

  @Override
  public void setMessageSource(MessageSource messageSource) {
    Assert.notNull(messageSource, "messageSource is required");
    this.messages = new MessageSourceAccessor(messageSource);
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

}

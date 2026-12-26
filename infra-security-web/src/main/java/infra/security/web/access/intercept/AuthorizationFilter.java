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

package infra.security.web.access.intercept;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.context.ApplicationEventPublisher;
import infra.util.Assert;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.event.AuthorizationDeniedEvent;
import infra.security.authorization.event.AuthorizationGrantedEvent;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * An authorization filter that restricts access to the URL using
 * {@link AuthorizationManager}.
 *
 * @author Evgeniy Cheban
 */
public class AuthorizationFilter extends GenericFilterBean {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private final AuthorizationManager<ServerHttpExchange> authorizationManager;

  private AuthorizationEventPublisher eventPublisher = new NoopAuthorizationEventPublisher();

  private boolean observeOncePerRequest = false;

  /**
   * Creates an instance.
   *
   * @param authorizationManager the {@link AuthorizationManager} to use
   */
  public AuthorizationFilter(AuthorizationManager<ServerHttpExchange> authorizationManager) {
    Assert.notNull(authorizationManager, "authorizationManager is required");
    this.authorizationManager = authorizationManager;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (this.observeOncePerRequest && isApplied(request)) {
      chain.doFilter(request);
      return;
    }

    String alreadyFilteredAttributeName = getAlreadyFilteredAttributeName();
    request.setAttribute(alreadyFilteredAttributeName, Boolean.TRUE);
    try {
      AuthorizationResult result = this.authorizationManager.authorize(this::getAuthentication, request);
      this.eventPublisher.publishAuthorizationEvent(this::getAuthentication, request, result);
      if (result != null && !result.isGranted()) {
        throw new AuthorizationDeniedException("Access Denied", result);
      }
      chain.doFilter(request);
    }
    finally {
      request.removeAttribute(alreadyFilteredAttributeName);
    }
  }

  private boolean isApplied(ServerHttpExchange request) {
    return request.getAttribute(getAlreadyFilteredAttributeName()) != null;
  }

  private String getAlreadyFilteredAttributeName() {
    String name = getFilterName();
    if (name == null) {
      name = getClass().getName();
    }
    return name + ".APPLIED";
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

  private Authentication getAuthentication() {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (authentication == null) {
      throw new AuthenticationCredentialsNotFoundException(
              "An Authentication object was not found in the SecurityContext");
    }
    return authentication;
  }

  /**
   * Use this {@link AuthorizationEventPublisher} to publish
   * {@link AuthorizationDeniedEvent}s and {@link AuthorizationGrantedEvent}s.
   *
   * @param eventPublisher the {@link ApplicationEventPublisher} to use
   */
  public void setAuthorizationEventPublisher(AuthorizationEventPublisher eventPublisher) {
    Assert.notNull(eventPublisher, "eventPublisher is required");
    this.eventPublisher = eventPublisher;
  }

  /**
   * Gets the {@link AuthorizationManager} used by this filter
   *
   * @return the {@link AuthorizationManager}
   */
  public AuthorizationManager<ServerHttpExchange> getAuthorizationManager() {
    return this.authorizationManager;
  }

  public boolean isObserveOncePerRequest() {
    return this.observeOncePerRequest;
  }

  /**
   * Sets whether this filter apply only once per request. By default, this is
   * <code>false</code>, meaning the filter will execute on every request. Sometimes
   * users may wish it to execute more than once per request, such as when JSP forwards
   * are being used and filter security is desired on each included fragment of the HTTP
   * request.
   *
   * @param observeOncePerRequest whether the filter should only be applied once per
   * request
   */
  public void setObserveOncePerRequest(boolean observeOncePerRequest) {
    this.observeOncePerRequest = observeOncePerRequest;
  }

  private static class NoopAuthorizationEventPublisher implements AuthorizationEventPublisher {

    @Override
    public <T> void publishAuthorizationEvent(Supplier<Authentication> authentication, T object, @Nullable AuthorizationResult result) {
    }

  }

}

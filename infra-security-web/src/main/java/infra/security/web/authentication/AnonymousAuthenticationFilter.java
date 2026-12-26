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

package infra.security.web.authentication;

import java.util.List;
import java.util.function.Supplier;

import infra.beans.factory.InitializingBean;
import infra.util.Assert;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.util.function.SingletonSupplier;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Detects if there is no {@code Authentication} object in the
 * {@code SecurityContextHolder}, and populates it with one if needed.
 *
 * @author Ben Alex
 * @author Luke Taylor
 * @author Evgeniy Cheban
 */
public class AnonymousAuthenticationFilter extends GenericFilterBean implements InitializingBean {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource = new WebAuthenticationDetailsSource();

  private final String key;

  private final Object principal;

  private final List<GrantedAuthority> authorities;

  /**
   * Creates a filter with a principal named "anonymousUser" and the single authority
   * "ROLE_ANONYMOUS".
   *
   * @param key the key to identify tokens created by this filter
   */
  public AnonymousAuthenticationFilter(String key) {
    this(key, "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
  }

  /**
   * @param key key the key to identify tokens created by this filter
   * @param principal the principal which will be used to represent anonymous users
   * @param authorities the authority list for anonymous users
   */
  public AnonymousAuthenticationFilter(String key, Object principal, List<GrantedAuthority> authorities) {
    Assert.hasLength(key, "key cannot be null or empty");
    Assert.notNull(principal, "Anonymous authentication principal must be set");
    Assert.notNull(authorities, "Anonymous authorities must be set");
    this.key = key;
    this.principal = principal;
    this.authorities = authorities;
  }

  @Override
  public void afterPropertiesSet() {
    Assert.hasLength(this.key, "key must have length");
    Assert.notNull(this.principal, "Anonymous authentication principal must be set");
    Assert.notNull(this.authorities, "Anonymous authorities must be set");
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    Supplier<SecurityContext> deferredContext = this.securityContextHolderStrategy.getDeferredContext();
    this.securityContextHolderStrategy.setDeferredContext(defaultWithAnonymous(request, deferredContext));
    chain.doFilter(request);
  }

  private Supplier<SecurityContext> defaultWithAnonymous(ServerHttpExchange request, Supplier<SecurityContext> currentDeferredContext) {
    return SingletonSupplier.of(() -> {
      SecurityContext currentContext = currentDeferredContext.get();
      return defaultWithAnonymous(request, currentContext);
    });
  }

  private SecurityContext defaultWithAnonymous(ServerHttpExchange request, SecurityContext currentContext) {
    Authentication currentAuthentication = currentContext.getAuthentication();
    if (currentAuthentication == null) {
      Authentication anonymous = createAuthentication(request);
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Set SecurityContextHolder to {}", anonymous);
      }
      else {
        this.logger.debug("Set SecurityContextHolder to anonymous SecurityContext");
      }
      SecurityContext anonymousContext = this.securityContextHolderStrategy.createEmptyContext();
      anonymousContext.setAuthentication(anonymous);
      return anonymousContext;
    }
    else {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not set SecurityContextHolder since already authenticated {}", currentAuthentication);
      }
    }
    return currentContext;
  }

  protected Authentication createAuthentication(ServerHttpExchange request) {
    AnonymousAuthenticationToken token = new AnonymousAuthenticationToken(this.key, this.principal,
            this.authorities);
    token.setDetails(this.authenticationDetailsSource.buildDetails(request));
    return token;
  }

  public void setAuthenticationDetailsSource(
          AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "AuthenticationDetailsSource required");
    this.authenticationDetailsSource = authenticationDetailsSource;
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

  public Object getPrincipal() {
    return this.principal;
  }

  public List<GrantedAuthority> getAuthorities() {
    return this.authorities;
  }

}

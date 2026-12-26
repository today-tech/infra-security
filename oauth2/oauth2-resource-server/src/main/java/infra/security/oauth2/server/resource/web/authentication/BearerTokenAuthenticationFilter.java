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

package infra.security.oauth2.server.resource.web.authentication;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationManagerResolver;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.core.ClaimAccessor;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.server.resource.BearerTokenError;
import infra.security.oauth2.server.resource.BearerTokenErrors;
import infra.security.oauth2.server.resource.authentication.AbstractOAuth2TokenAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import infra.security.oauth2.server.resource.authentication.OpaqueTokenAuthenticationProvider;
import infra.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import infra.security.oauth2.server.resource.web.BearerTokenResolver;
import infra.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationEntryPointFailureHandler;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.util.CollectionUtils;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * Authenticates requests that contain an OAuth 2.0
 * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
 * Token</a>.
 * <p>
 * This filter should be wired with an {@link AuthenticationManager} that can authenticate
 * a {@link BearerTokenAuthenticationToken}.
 *
 * @author Josh Cummings
 * @author Vedran Pavic
 * @author Joe Grandja
 * @author Jeongjin Kim
 * @see <a href="https://tools.ietf.org/html/rfc6750" target="_blank">The OAuth 2.0
 * Authorization Framework: Bearer Token Usage</a>
 * @see JwtAuthenticationProvider
 */
public class BearerTokenAuthenticationFilter implements Filter {

  private static final Logger logger = LoggerFactory.getLogger(BearerTokenAuthenticationFilter.class);

  private final AuthenticationManagerResolver<ServerHttpExchange> authenticationManagerResolver;

  private final AuthenticationConverter authenticationConverter;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private AuthenticationEntryPoint authenticationEntryPoint = new BearerTokenAuthenticationEntryPoint();

  private AuthenticationFailureHandler authenticationFailureHandler = new AuthenticationEntryPointFailureHandler(
          (request, exception) -> this.authenticationEntryPoint.commence(request, exception));

  private SecurityContextRepository securityContextRepository = new RequestAttributeSecurityContextRepository();

  /**
   * Construct a {@code BearerTokenAuthenticationFilter} using the provided parameter(s)
   */
  public BearerTokenAuthenticationFilter(
          AuthenticationManagerResolver<ServerHttpExchange> authenticationManagerResolver) {
    this(authenticationManagerResolver, new BearerTokenAuthenticationConverter());
  }

  /**
   * Construct a {@code BearerTokenAuthenticationFilter} using the provided parameter(s)
   */
  public BearerTokenAuthenticationFilter(AuthenticationManager authenticationManager) {
    this(authenticationManager, new BearerTokenAuthenticationConverter());
  }

  /**
   * Construct this filter using the provided parameters
   *
   * @param authenticationManager the {@link AuthenticationManager} to use
   * @param authenticationConverter the {@link AuthenticationConverter} to use
   * @see JwtAuthenticationProvider
   * @see OpaqueTokenAuthenticationProvider
   * @see BearerTokenAuthenticationConverter
   */
  public BearerTokenAuthenticationFilter(AuthenticationManager authenticationManager,
          AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationManagerResolver = (authentication) -> authenticationManager;
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Construct this filter using the provided parameters
   *
   * @param authenticationManagerResolver the {@link AuthenticationManagerResolver} to
   * use
   * @param authenticationConverter the {@link AuthenticationConverter} to use
   * @see JwtAuthenticationProvider
   * @see OpaqueTokenAuthenticationProvider
   * @see BearerTokenAuthenticationConverter
   */
  public BearerTokenAuthenticationFilter(AuthenticationManagerResolver<ServerHttpExchange> authenticationManagerResolver,
          AuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationManagerResolver, "authenticationManagerResolver is required");
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationManagerResolver = authenticationManagerResolver;
    this.authenticationConverter = authenticationConverter;
  }

  /**
   * Extract any
   * <a href="https://tools.ietf.org/html/rfc6750#section-1.2" target="_blank">Bearer
   * Token</a> from the request and attempt an authentication.
   */
  @Override
  public void doFilter(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    Authentication authenticationRequest;
    try {
      authenticationRequest = this.authenticationConverter.convert(request);
    }
    catch (OAuth2AuthenticationException invalid) {
      logger.trace("Sending to authentication entry point since failed to resolve bearer token", invalid);
      this.authenticationEntryPoint.commence(request, invalid);
      return;
    }

    if (authenticationRequest == null) {
      logger.trace("Did not process request since did not find bearer token");
      filterChain.doFilter(request);
      return;
    }

    try {
      AuthenticationManager authenticationManager = this.authenticationManagerResolver.resolve(request);
      Authentication authenticationResult = authenticationManager.authenticate(authenticationRequest);
      if (isDPoPBoundAccessToken(authenticationResult)) {
        // Prevent downgraded usage of DPoP-bound access tokens,
        // by rejecting a DPoP-bound access token received as a bearer token.
        BearerTokenError error = BearerTokenErrors.invalidToken("Invalid bearer token");
        throw new OAuth2AuthenticationException(error);
      }
      Authentication current = this.securityContextHolderStrategy.getContext().getAuthentication();
      if (current != null && current.isAuthenticated() && declaresToBuilder(authenticationResult)) {
        authenticationResult = authenticationResult.toBuilder().authorities((a) -> {
          Set<String> newAuthorities = a.stream()
                  .map(GrantedAuthority::getAuthority)
                  .collect(Collectors.toUnmodifiableSet());
          for (GrantedAuthority currentAuthority : current.getAuthorities()) {
            if (!newAuthorities.contains(currentAuthority.getAuthority())) {
              a.add(currentAuthority);
            }
          }
        }).build();
      }
      SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
      context.setAuthentication(authenticationResult);
      this.securityContextHolderStrategy.setContext(context);
      this.securityContextRepository.saveContext(context, request);
      if (logger.isDebugEnabled()) {
        logger.debug("Set SecurityContextHolder to {}", authenticationResult);
      }
      filterChain.doFilter(request);
    }
    catch (AuthenticationException failed) {
      this.securityContextHolderStrategy.clearContext();
      logger.trace("Failed to process authentication request", failed);
      this.authenticationFailureHandler.onAuthenticationFailure(request, failed);
    }
  }

  private static boolean declaresToBuilder(Authentication authentication) {
    for (Method method : authentication.getClass().getDeclaredMethods()) {
      if (method.getName().equals("toBuilder") && method.getParameterTypes().length == 0) {
        return true;
      }
    }
    return false;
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

  /**
   * Sets the {@link SecurityContextRepository} to save the {@link SecurityContext} on
   * authentication success. The default action is not to save the
   * {@link SecurityContext}.
   *
   * @param securityContextRepository the {@link SecurityContextRepository} to use.
   * Cannot be null.
   */
  public void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    Assert.notNull(securityContextRepository, "securityContextRepository is required");
    this.securityContextRepository = securityContextRepository;
  }

  /**
   * Set the {@link BearerTokenResolver} to use. Defaults to
   * {@link DefaultBearerTokenResolver}.
   *
   * @param bearerTokenResolver the {@code BearerTokenResolver} to use
   * @see BearerTokenAuthenticationConverter
   * @deprecated Please provide an {@link AuthenticationConverter} in the constructor
   * instead
   */
  @Deprecated
  public void setBearerTokenResolver(BearerTokenResolver bearerTokenResolver) {
    Assert.notNull(bearerTokenResolver, "bearerTokenResolver is required");
    if (this.authenticationConverter instanceof BearerTokenAuthenticationConverter converter) {
      converter.setBearerTokenResolver(bearerTokenResolver);
    }
    else {
      throw new IllegalArgumentException(
              "You cannot both specify an AuthenticationConverter and a BearerTokenResolver.");
    }
  }

  /**
   * Set the {@link AuthenticationEntryPoint} to use. Defaults to
   * {@link BearerTokenAuthenticationEntryPoint}.
   *
   * @param authenticationEntryPoint the {@code AuthenticationEntryPoint} to use
   */
  public void setAuthenticationEntryPoint(final AuthenticationEntryPoint authenticationEntryPoint) {
    Assert.notNull(authenticationEntryPoint, "authenticationEntryPoint is required");
    this.authenticationEntryPoint = authenticationEntryPoint;
  }

  /**
   * Set the {@link AuthenticationFailureHandler} to use. Default implementation invokes
   * {@link AuthenticationEntryPoint}.
   *
   * @param authenticationFailureHandler the {@code AuthenticationFailureHandler} to use
   */
  public void setAuthenticationFailureHandler(final AuthenticationFailureHandler authenticationFailureHandler) {
    Assert.notNull(authenticationFailureHandler, "authenticationFailureHandler is required");
    this.authenticationFailureHandler = authenticationFailureHandler;
  }

  /**
   * Set the {@link AuthenticationDetailsSource} to use. Defaults to
   * {@link WebAuthenticationDetailsSource}.
   *
   * @param authenticationDetailsSource the {@code AuthenticationDetailsSource} to use
   * @see BearerTokenAuthenticationConverter
   * @deprecated Please provide an {@link AuthenticationConverter} in the constructor
   * and set the {@link AuthenticationDetailsSource} there instead. For example, you can
   * use {@link BearerTokenAuthenticationConverter#setAuthenticationDetailsSource}
   */
  @Deprecated
  public void setAuthenticationDetailsSource(
          AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource) {
    Assert.notNull(authenticationDetailsSource, "authenticationDetailsSource is required");
    if (this.authenticationConverter instanceof BearerTokenAuthenticationConverter converter) {
      converter.setAuthenticationDetailsSource(authenticationDetailsSource);
    }
    else {
      throw new IllegalArgumentException(
              "You cannot specify both an AuthenticationConverter and an AuthenticationDetailsSource");
    }
  }

  private static boolean isDPoPBoundAccessToken(Authentication authentication) {
    if (!(authentication instanceof AbstractOAuth2TokenAuthenticationToken<?> accessTokenAuthentication)) {
      return false;
    }
    ClaimAccessor accessTokenClaims = accessTokenAuthentication::getTokenAttributes;
    String jwkThumbprintClaim = null;
    Map<String, Object> confirmationMethodClaim = accessTokenClaims.getClaimAsMap("cnf");
    if (CollectionUtils.isNotEmpty(confirmationMethodClaim) && confirmationMethodClaim.containsKey("jkt")) {
      jwkThumbprintClaim = (String) confirmationMethodClaim.get("jkt");
    }
    return StringUtils.hasText(jwkThumbprintClaim);
  }

}

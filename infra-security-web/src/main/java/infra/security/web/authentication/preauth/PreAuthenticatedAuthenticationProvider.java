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

package infra.security.web.authentication.preauth;

import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.function.Supplier;

import infra.beans.factory.InitializingBean;
import infra.core.Ordered;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.AccountStatusUserDetailsChecker;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.BadCredentialsException;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.userdetails.AuthenticationUserDetailsService;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsChecker;

/**
 * <p>
 * Processes a pre-authenticated authentication request. The request will typically
 * originate from a
 * {@link AbstractPreAuthenticatedProcessingFilter}
 * subclass.
 *
 * <p>
 * This authentication provider will not perform any checks on authentication requests, as
 * they should already be pre-authenticated. However, the AuthenticationUserDetailsService
 * implementation may still throw a UsernameNotFoundException, for example.
 *
 * @author Ruud Senden
 */
public class PreAuthenticatedAuthenticationProvider implements AuthenticationProvider, InitializingBean, Ordered {

  private static final Logger logger = LoggerFactory.getLogger(PreAuthenticatedAuthenticationProvider.class);

  @SuppressWarnings("NullAway.Init")
  private AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> preAuthenticatedUserDetailsService;

  private UserDetailsChecker userDetailsChecker = new AccountStatusUserDetailsChecker();

  private Supplier<Collection<GrantedAuthority>> grantedAuthoritySupplier = List::of;

  private boolean throwExceptionWhenTokenRejected;

  private int order = -1; // default: same as non-ordered

  /**
   * Check whether all required properties have been set.
   */
  @Override
  public void afterPropertiesSet() {
    Assert.notNull(this.preAuthenticatedUserDetailsService, "An AuthenticationUserDetailsService must be set");
  }

  /**
   * Authenticate the given PreAuthenticatedAuthenticationToken.
   * <p>
   * If the principal contained in the authentication object is null, the request will
   * be ignored to allow other providers to authenticate it.
   */
  @Override
  public @Nullable Authentication authenticate(Authentication authentication) throws AuthenticationException {
    if (!supports(authentication.getClass())) {
      return null;
    }
    logger.debug("PreAuthenticated authentication request: {}", authentication);
    if (authentication.getPrincipal() == null) {
      logger.debug("No pre-authenticated principal found in request.");
      if (this.throwExceptionWhenTokenRejected) {
        throw new BadCredentialsException("No pre-authenticated principal found in request.");
      }
      return null;
    }
    if (authentication.getCredentials() == null) {
      logger.debug("No pre-authenticated credentials found in request.");
      if (this.throwExceptionWhenTokenRejected) {
        throw new BadCredentialsException("No pre-authenticated credentials found in request.");
      }
      return null;
    }
    UserDetails userDetails = this.preAuthenticatedUserDetailsService.loadUserDetails((PreAuthenticatedAuthenticationToken) authentication);
    this.userDetailsChecker.check(userDetails);
    Collection<GrantedAuthority> authorities = new LinkedHashSet<>(userDetails.getAuthorities());
    authorities.addAll(this.grantedAuthoritySupplier.get());
    PreAuthenticatedAuthenticationToken result = new PreAuthenticatedAuthenticationToken(userDetails,
            authentication.getCredentials(), authorities);
    result.setDetails(authentication.getDetails());
    return result;
  }

  /**
   * Indicate that this provider only supports PreAuthenticatedAuthenticationToken
   * (sub)classes.
   */
  @Override
  public final boolean supports(Class<?> authentication) {
    return PreAuthenticatedAuthenticationToken.class.isAssignableFrom(authentication);
  }

  /**
   * Set the AuthenticatedUserDetailsService to be used to load the {@code UserDetails}
   * for the authenticated user.
   *
   * @param uds the service used to load details for a pre-authenticated user
   */
  public void setPreAuthenticatedUserDetailsService(
          AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> uds) {
    this.preAuthenticatedUserDetailsService = uds;
  }

  /**
   * If true, causes the provider to throw a BadCredentialsException if the presented
   * authentication request is invalid (contains a null principal or credentials).
   * Otherwise it will just return null. Defaults to false.
   */
  public void setThrowExceptionWhenTokenRejected(boolean throwExceptionWhenTokenRejected) {
    this.throwExceptionWhenTokenRejected = throwExceptionWhenTokenRejected;
  }

  /**
   * Sets the strategy which will be used to validate the loaded <tt>UserDetails</tt>
   * object for the user. Defaults to an {@link AccountStatusUserDetailsChecker}.
   *
   * @param userDetailsChecker the checker used to validate the loaded user details
   */
  public void setUserDetailsChecker(UserDetailsChecker userDetailsChecker) {
    Assert.notNull(userDetailsChecker, "userDetailsChecker is required");
    this.userDetailsChecker = userDetailsChecker;
  }

  /**
   * Sets authorities that this provider should grant once authentication completes
   *
   * @param grantedAuthoritySupplier the supplier that grants authorities
   */
  public void setGrantedAuthoritySupplier(Supplier<Collection<GrantedAuthority>> grantedAuthoritySupplier) {
    Assert.notNull(grantedAuthoritySupplier, "grantedAuthoritySupplier is required");
    this.grantedAuthoritySupplier = grantedAuthoritySupplier;
  }

  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int i) {
    this.order = i;
  }

}

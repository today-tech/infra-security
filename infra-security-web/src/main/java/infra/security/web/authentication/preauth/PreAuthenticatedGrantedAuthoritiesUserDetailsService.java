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

package infra.security.web.authentication.preauth;

import java.util.Collection;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.GrantedAuthoritiesContainer;
import infra.security.core.userdetails.AuthenticationUserDetailsService;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;

/**
 * <p>
 * This AuthenticationUserDetailsService implementation creates a UserDetails object based
 * solely on the information contained in the given PreAuthenticatedAuthenticationToken.
 * The user name is set to the name as returned by
 * PreAuthenticatedAuthenticationToken.getName(), the password is set to a fixed dummy
 * value (it will not be used by the PreAuthenticatedAuthenticationProvider anyway), and
 * the Granted Authorities are retrieved from the details object as returned by
 * PreAuthenticatedAuthenticationToken.getDetails().
 *
 * <p>
 * The details object as returned by PreAuthenticatedAuthenticationToken.getDetails() must
 * implement the {@link GrantedAuthoritiesContainer} interface for this implementation to
 * work.
 *
 * @author Ruud Senden
 */
public class PreAuthenticatedGrantedAuthoritiesUserDetailsService
        implements AuthenticationUserDetailsService<PreAuthenticatedAuthenticationToken> {

  /**
   * Get a UserDetails object based on the user name contained in the given token, and
   * the GrantedAuthorities as returned by the GrantedAuthoritiesContainer
   * implementation as returned by the token.getDetails() method.
   */
  @Override
  public final UserDetails loadUserDetails(PreAuthenticatedAuthenticationToken token) throws AuthenticationException {
    Assert.notNull(token.getDetails(), "token.getDetails() is required");
    Assert.isInstanceOf(GrantedAuthoritiesContainer.class, token.getDetails());
    Collection<? extends GrantedAuthority> authorities = ((GrantedAuthoritiesContainer) token.getDetails()).getGrantedAuthorities();
    return createUserDetails(token, authorities);
  }

  /**
   * Creates the final <tt>UserDetails</tt> object. Can be overridden to customize the
   * contents.
   *
   * @param token the authentication request token
   * @param authorities the pre-authenticated authorities.
   */
  protected UserDetails createUserDetails(Authentication token, Collection<? extends GrantedAuthority> authorities) {
    return new User(token.getName(), "N/A", true, true, true, true, authorities);
  }

}

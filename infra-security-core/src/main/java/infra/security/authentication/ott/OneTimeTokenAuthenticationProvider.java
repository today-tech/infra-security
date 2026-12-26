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

package infra.security.authentication.ott;

import java.util.Collection;
import java.util.HashSet;

import infra.util.Assert;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.BadCredentialsException;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.core.userdetails.UsernameNotFoundException;

/**
 * An {@link AuthenticationProvider} responsible for authenticating users based on
 * one-time tokens. It uses an {@link OneTimeTokenService} to consume tokens and an
 * {@link UserDetailsService} to fetch user authorities.
 *
 * @author Marcus da Coregio
 */
public final class OneTimeTokenAuthenticationProvider implements AuthenticationProvider {

  private static final String AUTHORITY = FactorGrantedAuthority.OTT_AUTHORITY;

  private final OneTimeTokenService oneTimeTokenService;

  private final UserDetailsService userDetailsService;

  public OneTimeTokenAuthenticationProvider(OneTimeTokenService oneTimeTokenService,
          UserDetailsService userDetailsService) {
    Assert.notNull(oneTimeTokenService, "oneTimeTokenService is required");
    Assert.notNull(userDetailsService, "userDetailsService is required");
    this.userDetailsService = userDetailsService;
    this.oneTimeTokenService = oneTimeTokenService;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    OneTimeTokenAuthenticationToken otpAuthenticationToken = (OneTimeTokenAuthenticationToken) authentication;
    OneTimeToken consumed = this.oneTimeTokenService.consume(otpAuthenticationToken);
    if (consumed == null) {
      throw new InvalidOneTimeTokenException("Invalid token");
    }
    try {
      UserDetails user = this.userDetailsService.loadUserByUsername(consumed.getUsername());
      Collection<GrantedAuthority> authorities = new HashSet<>(user.getAuthorities());
      authorities.add(FactorGrantedAuthority.fromAuthority(AUTHORITY));
      OneTimeTokenAuthentication authenticated = new OneTimeTokenAuthentication(user, authorities);
      authenticated.setDetails(otpAuthenticationToken.getDetails());
      return authenticated;
    }
    catch (UsernameNotFoundException ex) {
      throw new BadCredentialsException("Failed to authenticate the one-time token");
    }
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return OneTimeTokenAuthenticationToken.class.isAssignableFrom(authentication);
  }

}

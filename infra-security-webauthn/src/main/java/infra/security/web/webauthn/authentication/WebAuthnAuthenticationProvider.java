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

package infra.security.web.webauthn.authentication;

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
import infra.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import infra.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import infra.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

/**
 * An {@link AuthenticationProvider} that uses {@link WebAuthnRelyingPartyOperations} for
 * authentication using an {@link WebAuthnAuthenticationRequestToken}. First
 * {@link WebAuthnRelyingPartyOperations#authenticate(RelyingPartyAuthenticationRequest)}
 * is invoked. The result is a username passed into {@link UserDetailsService}. The
 * {@link UserDetails} is used to create an {@link Authentication}.
 *
 * @author Rob Winch
 */
public class WebAuthnAuthenticationProvider implements AuthenticationProvider {

  private static final String AUTHORITY = FactorGrantedAuthority.WEBAUTHN_AUTHORITY;

  private final WebAuthnRelyingPartyOperations relyingPartyOperations;

  private final UserDetailsService userDetailsService;

  /**
   * Creates a new instance.
   *
   * @param relyingPartyOperations the {@link WebAuthnRelyingPartyOperations} to use.
   * Cannot be null.
   * @param userDetailsService the {@link UserDetailsService} to use. Cannot be null.
   */
  public WebAuthnAuthenticationProvider(WebAuthnRelyingPartyOperations relyingPartyOperations, UserDetailsService userDetailsService) {
    Assert.notNull(relyingPartyOperations, "relyingPartyOperations is required");
    Assert.notNull(userDetailsService, "userDetailsService is required");
    this.relyingPartyOperations = relyingPartyOperations;
    this.userDetailsService = userDetailsService;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    WebAuthnAuthenticationRequestToken webAuthnRequest = (WebAuthnAuthenticationRequestToken) authentication;
    try {
      PublicKeyCredentialUserEntity userEntity = this.relyingPartyOperations
              .authenticate(webAuthnRequest.getWebAuthnRequest());
      String username = userEntity.getName();
      UserDetails userDetails = this.userDetailsService.loadUserByUsername(username);
      Collection<GrantedAuthority> authorities = new HashSet<>(userDetails.getAuthorities());
      authorities.add(FactorGrantedAuthority.fromAuthority(AUTHORITY));
      return new WebAuthnAuthentication(userEntity, authorities);
    }
    catch (RuntimeException ex) {
      throw new BadCredentialsException(ex.getMessage(), ex);
    }
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return WebAuthnAuthenticationRequestToken.class.isAssignableFrom(authentication);
  }

}

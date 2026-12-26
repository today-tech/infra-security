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

package infra.security.kerberos.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import org.jspecify.annotations.Nullable;
import infra.beans.factory.InitializingBean;
import infra.util.Assert;

import infra.security.authentication.AccountStatusUserDetailsChecker;
import infra.security.authentication.AuthenticationProvider;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsChecker;
import infra.security.core.userdetails.UserDetailsService;

/**
 * <p>
 * Authentication Provider which validates Kerberos Service Tickets or SPNEGO Tokens
 * (which includes Kerberos Service Tickets).
 * </p>
 *
 * <p>
 * It needs a <code>KerberosTicketValidator</code>, which contains the code to validate
 * the ticket, as this code is different between SUN and IBM JRE.<br>
 * It also needs an <code>UserDetailsService</code> to load the user properties and the
 * <code>GrantedAuthorities</code>, as we only get back the username from Kerberos
 * </p>
 *
 * You can see an example configuration in
 * <code>SpnegoAuthenticationProcessingFilter</code>.
 *
 * @author Mike Wiesner
 * @author Jeremy Stone
 * @see KerberosTicketValidator
 * @see UserDetailsService
 */
public class KerberosServiceAuthenticationProvider implements AuthenticationProvider, InitializingBean {

  private static final Logger LOG = LoggerFactory.getLogger(KerberosServiceAuthenticationProvider.class);

  private @Nullable KerberosTicketValidator ticketValidator;

  private @Nullable UserDetailsService userDetailsService;

  private UserDetailsChecker userDetailsChecker = new AccountStatusUserDetailsChecker();

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    KerberosServiceRequestToken auth = (KerberosServiceRequestToken) authentication;
    byte[] token = auth.getToken();
    LOG.debug("Try to validate Kerberos Token");
    if (this.ticketValidator == null) {
      throw new IllegalStateException("ticketValidator must be set");
    }
    if (this.userDetailsService == null) {
      throw new IllegalStateException("userDetailsService must be set");
    }
    KerberosTicketValidation ticketValidation = this.ticketValidator.validateTicket(token);
    LOG.debug("Successfully validated " + ticketValidation.username());
    UserDetails userDetails = this.userDetailsService.loadUserByUsername(ticketValidation.username());
    this.userDetailsChecker.check(userDetails);
    additionalAuthenticationChecks(userDetails, auth);
    KerberosServiceRequestToken responseAuth = new KerberosServiceRequestToken(userDetails, ticketValidation,
            userDetails.getAuthorities(), token);
    responseAuth.setDetails(authentication.getDetails());
    return responseAuth;
  }

  @Override
  public boolean supports(Class<? extends Object> auth) {
    return KerberosServiceRequestToken.class.isAssignableFrom(auth);
  }

  @Override
  public void afterPropertiesSet() throws Exception {
    Assert.notNull(this.ticketValidator, "ticketValidator must be specified");
    Assert.notNull(this.userDetailsService, "userDetailsService must be specified");
  }

  /**
   * The <code>UserDetailsService</code> to use, for loading the user properties and the
   * <code>GrantedAuthorities</code>.
   *
   * @param userDetailsService the new user details service
   */
  public void setUserDetailsService(UserDetailsService userDetailsService) {
    this.userDetailsService = userDetailsService;
  }

  /**
   * The <code>KerberosTicketValidator</code> to use, for validating the Kerberos/SPNEGO
   * tickets.
   *
   * @param ticketValidator the new ticket validator
   */
  public void setTicketValidator(KerberosTicketValidator ticketValidator) {
    this.ticketValidator = ticketValidator;
  }

  /**
   * Allows subclasses to perform any additional checks of a returned
   * <code>UserDetails</code> for a given authentication request.
   *
   * @param userDetails as retrieved from the {@link UserDetailsService}
   * @param authentication validated {@link KerberosServiceRequestToken}
   * @throws AuthenticationException AuthenticationException if the credentials could
   * not be validated (generally a <code>BadCredentialsException</code>, an
   * <code>AuthenticationServiceException</code>)
   */
  protected void additionalAuthenticationChecks(UserDetails userDetails, KerberosServiceRequestToken authentication)
          throws AuthenticationException {
  }

}

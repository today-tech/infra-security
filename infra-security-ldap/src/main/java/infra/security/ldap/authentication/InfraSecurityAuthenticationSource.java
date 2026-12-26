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

package infra.security.ldap.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.util.Assert;

import infra.ldap.core.AuthenticationSource;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.ldap.userdetails.LdapUserDetails;

/**
 * An AuthenticationSource to retrieve authentication information stored in Spring
 * Security's {@link SecurityContextHolder}.
 * <p>
 * This is a copy of Spring LDAP's AcegiAuthenticationSource, updated for use with Spring
 * Security 2.0.
 *
 * @author Mattias Arthursson
 * @author Luke Taylor
 */
public class InfraSecurityAuthenticationSource implements AuthenticationSource {

  private static final Logger log = LoggerFactory.getLogger(InfraSecurityAuthenticationSource.class);

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  /**
   * Get the principals of the logged in user, in this case the distinguished name.
   *
   * @return the distinguished name of the logged in user.
   */
  @Override
  public String getPrincipal() {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (authentication == null) {
      log.debug("Returning empty String as Principal since authentication is null");
      return "";
    }
    Object principal = authentication.getPrincipal();
    if (principal instanceof LdapUserDetails details) {
      return details.getDn();
    }
    if (authentication instanceof AnonymousAuthenticationToken) {
      log.debug("Returning empty String as Principal since authentication is anonymous");
      return "";
    }
    throw new IllegalArgumentException(
            "The principal property of the authentication object" + "needs to be an LdapUserDetails.");
  }

  /**
   * @see infra.ldap.core.AuthenticationSource#getCredentials()
   */
  @Override
  public String getCredentials() {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (authentication == null) {
      log.debug("Returning empty String as Credentials since authentication is null");
      return "";
    }
    String password = (String) authentication.getCredentials();
    if (password == null) {
      log.debug("Returning empty String as Credentials since password is null");
      return "";
    }
    return password;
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

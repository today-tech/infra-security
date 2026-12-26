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

package infra.security.config.ldap;

import infra.ldap.core.support.BaseLdapPathContextSource;
import infra.util.Assert;

import infra.security.authentication.AuthenticationManager;
import infra.security.crypto.password.PasswordEncoder;
import infra.security.ldap.authentication.PasswordComparisonAuthenticator;

/**
 * Creates an {@link AuthenticationManager} that can perform LDAP authentication using
 * password comparison.
 *
 * @author Eleftheria Stein
 */
public class LdapPasswordComparisonAuthenticationManagerFactory
        extends AbstractLdapAuthenticationManagerFactory<PasswordComparisonAuthenticator> {

  private PasswordEncoder passwordEncoder;

  private String passwordAttribute;

  public LdapPasswordComparisonAuthenticationManagerFactory(BaseLdapPathContextSource contextSource,
          PasswordEncoder passwordEncoder) {
    super(contextSource);
    setPasswordEncoder(passwordEncoder);
  }

  /**
   * Specifies the {@link PasswordEncoder} to be used when authenticating with password
   * comparison.
   *
   * @param passwordEncoder the {@link PasswordEncoder} to use
   */
  public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
    Assert.notNull(passwordEncoder, "passwordEncoder is required");
    this.passwordEncoder = passwordEncoder;
  }

  /**
   * The attribute in the directory which contains the user password. Only used when
   * authenticating with password comparison. Defaults to "userPassword".
   *
   * @param passwordAttribute the attribute in the directory which contains the user
   * password
   */
  public void setPasswordAttribute(String passwordAttribute) {
    this.passwordAttribute = passwordAttribute;
  }

  @Override
  protected PasswordComparisonAuthenticator createDefaultLdapAuthenticator() {
    PasswordComparisonAuthenticator ldapAuthenticator = new PasswordComparisonAuthenticator(getContextSource());
    if (this.passwordAttribute != null) {
      ldapAuthenticator.setPasswordAttributeName(this.passwordAttribute);
    }
    ldapAuthenticator.setPasswordEncoder(this.passwordEncoder);
    return ldapAuthenticator;
  }

}

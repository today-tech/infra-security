/*
 * Copyright 2004, 2005, 2006 Acegi Technology Pty Limited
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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.annotation.Autowired;
import infra.ldap.core.DirContextAdapter;
import infra.ldap.core.DistinguishedName;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.crypto.keygen.KeyGenerators;
import infra.security.crypto.password.LdapShaPasswordEncoder;
import infra.security.crypto.password.NoOpPasswordEncoder;
import infra.security.ldap.UnboundIdContainerConfig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link PasswordComparisonAuthenticator}.
 *
 * @author Luke Taylor
 * @author Eddú Meléndez
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = UnboundIdContainerConfig.class)
@SuppressWarnings("deprecation")
public class PasswordComparisonAuthenticatorTests {

  @Autowired
  private DefaultInfraSecurityContextSource contextSource;

  private PasswordComparisonAuthenticator authenticator;

  private Authentication bob;

  private Authentication ben;

  @BeforeEach
  public void setUp() {
    this.authenticator = new PasswordComparisonAuthenticator(this.contextSource);
    this.authenticator.setPasswordEncoder(NoOpPasswordEncoder.getInstance());
    this.authenticator.setUserDnPatterns(new String[] { "uid={0},ou=people" });
    this.bob = UsernamePasswordAuthenticationToken.unauthenticated("bob", "bobspassword");
    this.ben = UsernamePasswordAuthenticationToken.unauthenticated("ben", "benspassword");
  }

  @Test
  public void testAllAttributesAreRetrievedByDefault() {
    DirContextAdapter user = (DirContextAdapter) this.authenticator.authenticate(this.bob);
    // System.out.println(user.getAttributes().toString());
    assertThat(user.getAttributes().size()).withFailMessage("User should have 5 attributes").isEqualTo(5);
  }

  @Test
  public void testFailedSearchGivesUserNotFoundException() throws Exception {
    this.authenticator = new PasswordComparisonAuthenticator(this.contextSource);
    assertThat(this.authenticator.getUserDns("Bob")).withFailMessage("User DN matches shouldn't be available")
            .isEmpty();
    this.authenticator.setUserSearch(new MockUserSearch(null));
    this.authenticator.afterPropertiesSet();
    assertThatExceptionOfType(UsernameNotFoundException.class).isThrownBy(() -> this.authenticator
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("Joe", "pass")));
  }

  @Test
  public void testLdapPasswordCompareFailsWithWrongPassword() {
    // Don't retrieve the password
    this.authenticator.setUserAttributes(new String[] { "uid", "cn", "sn" });
    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.authenticator
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("bob", "wrongpass")));
  }

  @Test
  public void testMultipleDnPatternsWorkOk() {
    this.authenticator.setUserDnPatterns(new String[] { "uid={0},ou=nonexistent", "uid={0},ou=people" });
    this.authenticator.authenticate(this.bob);
  }

  @Test
  public void testOnlySpecifiedAttributesAreRetrieved() {
    this.authenticator.setUserAttributes(new String[] { "uid", "userPassword" });

    DirContextAdapter user = (DirContextAdapter) this.authenticator.authenticate(this.bob);
    assertThat(user.getAttributes().size()).withFailMessage("Should have retrieved 2 attribute (uid)").isEqualTo(2);
  }

  @Test
  public void testLdapCompareSucceedsWithCorrectPassword() {
    // Don't retrieve the password
    this.authenticator.setUserAttributes(new String[] { "uid" });
    this.authenticator.authenticate(this.bob);
  }

  @Test
  public void testLdapCompareSucceedsWithShaEncodedPassword() {
    // Don't retrieve the password
    this.authenticator.setUserAttributes(new String[] { "uid" });
    this.authenticator.setPasswordEncoder(new LdapShaPasswordEncoder(KeyGenerators.shared(0)));
    this.authenticator.setUsePasswordAttrCompare(false);
    this.authenticator.authenticate(this.ben);
  }

  @Test
  public void testPasswordEncoderCantBeNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.authenticator.setPasswordEncoder(null));
  }

  @Test
  public void testUseOfDifferentPasswordAttributeSucceeds() {
    this.authenticator.setPasswordAttributeName("uid");
    this.authenticator.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("bob", "bob"));
  }

  @Test
  public void testLdapCompareWithDifferentPasswordAttributeSucceeds() {
    this.authenticator.setUserAttributes(new String[] { "uid" });
    this.authenticator.setPasswordAttributeName("cn");
    this.authenticator.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("ben", "Ben Alex"));
  }

  @Test
  public void testWithUserSearch() {
    this.authenticator = new PasswordComparisonAuthenticator(this.contextSource);
    this.authenticator.setPasswordEncoder(NoOpPasswordEncoder.getInstance());
    assertThat(this.authenticator.getUserDns("Bob")).withFailMessage("User DN matches shouldn't be available")
            .isEmpty();

    DirContextAdapter ctx = new DirContextAdapter(new DistinguishedName("uid=Bob,ou=people"));
    ctx.setAttributeValue("userPassword", "bobspassword");

    this.authenticator.setUserSearch(new MockUserSearch(ctx));
    this.authenticator
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("shouldntbeused", "bobspassword"));
  }

}

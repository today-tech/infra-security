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

package infra.security.ldap.search;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.annotation.Autowired;
import infra.dao.IncorrectResultSizeDataAccessException;
import infra.ldap.core.DirContextOperations;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import javax.naming.ldap.LdapName;

import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.ldap.UnboundIdContainerConfig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for FilterBasedLdapUserSearch.
 *
 * @author Luke Taylor
 * @author Eddú Meléndez
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = UnboundIdContainerConfig.class)
public class FilterBasedLdapUserSearchTests {

  @Autowired
  private DefaultInfraSecurityContextSource contextSource;

  @Test
  public void basicSearchSucceeds() throws Exception {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=people", "(uid={0})", this.contextSource);
    locator.setSearchSubtree(false);
    locator.setSearchTimeLimit(0);
    locator.setDerefLinkFlag(false);

    DirContextOperations bob = locator.searchForUser("bob");
    assertThat(bob.getStringAttribute("uid")).isEqualTo("bob");

    assertThat(bob.getDn()).isEqualTo(new LdapName("uid=bob,ou=people"));
  }

  @Test
  public void searchForNameWithCommaSucceeds() throws Exception {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=people", "(uid={0})", this.contextSource);
    locator.setSearchSubtree(false);

    DirContextOperations jerry = locator.searchForUser("jerry");
    assertThat(jerry.getStringAttribute("uid")).isEqualTo("jerry");

    assertThat(jerry.getDn()).isEqualTo(new LdapName("cn=mouse\\, jerry,ou=people"));
  }

  // Try some funny business with filters.
  @Test
  public void extraFilterPartToExcludeBob() {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=people",
            "(&(cn=*)(!(|(uid={0})(uid=rod)(uid=jerry)(uid=slashguy)(uid=javadude)(uid=groovydude)(uid=closuredude)(uid=scaladude))))",
            this.contextSource);

    // Search for bob, get back ben...
    DirContextOperations ben = locator.searchForUser("bob");
    assertThat(ben.getStringAttribute("cn")).isEqualTo("Ben Alex");
  }

  @Test
  public void searchFailsOnMultipleMatches() {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=people", "(cn=*)", this.contextSource);
    assertThatExceptionOfType(IncorrectResultSizeDataAccessException.class)
            .isThrownBy(() -> locator.searchForUser("Ignored"));
  }

  @Test
  public void searchForInvalidUserFails() {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=people", "(uid={0})", this.contextSource);
    assertThatExceptionOfType(UsernameNotFoundException.class).isThrownBy(() -> locator.searchForUser("Joe"));
  }

  @Test
  public void subTreeSearchSucceeds() throws Exception {
    // Don't set the searchBase, so search from the root.
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("", "(cn={0})", this.contextSource);
    locator.setSearchSubtree(true);

    DirContextOperations ben = locator.searchForUser("Ben Alex");
    assertThat(ben.getStringAttribute("uid")).isEqualTo("ben");

    assertThat(ben.getDn()).isEqualTo(new LdapName("uid=ben,ou=people"));
  }

  @Test
  public void searchWithDifferentSearchBaseIsSuccessful() {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=otherpeople", "(cn={0})",
            this.contextSource);
    DirContextOperations joe = locator.searchForUser("Joe Smeth");
    assertThat(joe.getStringAttribute("cn")).isEqualTo("Joe Smeth");
  }

}

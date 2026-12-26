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

package infra.security.ldap.search;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.DisposableBean;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.ldap.core.ContextSource;
import infra.ldap.core.DirContextOperations;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import javax.naming.ldap.LdapName;

import infra.security.ldap.server.UnboundIdContainer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Additional tests for {@link FilterBasedLdapUserSearch} with spaces in the base dn.
 *
 * @author Steve Riesenberg
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = FilterBasedLdapUserSearchWithSpacesTests.UnboundIdContainerWithSpacesConfig.class)
public class FilterBasedLdapUserSearchWithSpacesTests {

  @Autowired
  private DefaultInfraSecurityContextSource contextSource;

  // gh-9742
  @Test
  public void searchForUserWhenSpacesInBaseDnThenSuccess() throws Exception {
    FilterBasedLdapUserSearch locator = new FilterBasedLdapUserSearch("ou=space cadets", "(uid={0})",
            this.contextSource);
    locator.setSearchSubtree(false);
    locator.setSearchTimeLimit(0);
    locator.setDerefLinkFlag(false);

    DirContextOperations bob = locator.searchForUser("space cadet");
    assertThat(bob.getStringAttribute("uid")).isEqualTo("space cadet");
    assertThat(bob.getDn()).isEqualTo(new LdapName("uid=space cadet,ou=space cadets"));
  }

  @Configuration
  static class UnboundIdContainerWithSpacesConfig implements DisposableBean {

    private UnboundIdContainer container;

    @Bean
    UnboundIdContainer ldapContainer() {
      this.container = new UnboundIdContainer("dc=infra framework,dc=org",
              "classpath:test-server-with-spaces.ldif");
      this.container.setPort(0);
      return this.container;
    }

    @Bean
    ContextSource contextSource(UnboundIdContainer ldapContainer) {
      return new DefaultInfraSecurityContextSource(
              "ldap://127.0.0.1:" + ldapContainer.getPort() + "/dc=spring%20framework,dc=org");
    }

    @Override
    public void destroy() {
      this.container.stop();
    }

  }

}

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

package infra.security.ldap.userdetails;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.DisposableBean;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.ldap.core.ContextSource;
import infra.ldap.core.DirContextAdapter;
import infra.ldap.core.DistinguishedName;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import java.util.Set;

import infra.security.core.authority.AuthorityUtils;
import infra.security.ldap.server.UnboundIdContainer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Dayan Kodippily
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration(
        classes = DefaultLdapAuthoritiesPopulatorGetGrantedAuthoritiesTests.UnboundIdContainerWithUndefinedGroupRoleAttributeConfig.class)
public class DefaultLdapAuthoritiesPopulatorGetGrantedAuthoritiesTests {

  @Autowired
  private DefaultInfraSecurityContextSource contextSource;

  private DefaultLdapAuthoritiesPopulator populator;

  @BeforeEach
  public void setUp() {
    this.populator = new DefaultLdapAuthoritiesPopulator(this.contextSource, "ou=groups");
    this.populator.setIgnorePartialResultException(false);
  }

  @Test
  @SuppressWarnings("deprecation")
  public void groupSearchDoesNotAllowNullRoles() {
    this.populator.setRolePrefix("ROLE_");
    this.populator.setGroupRoleAttribute("ou");
    this.populator.setSearchSubtree(true);
    this.populator.setSearchSubtree(false);
    this.populator.setConvertToUpperCase(true);
    this.populator.setGroupSearchFilter("(member={0})");

    DirContextAdapter ctx = new DirContextAdapter(
            new DistinguishedName("uid=dayan,ou=people,dc=springframework,dc=org"));

    Set<String> authorities = AuthorityUtils.authorityListToSet(this.populator.getGrantedAuthorities(ctx, "dayan"));

    assertThat(authorities).as("Should have 1 role").hasSize(2);

    assertThat(authorities).contains("ROLE_DEVELOPER");
    assertThat(authorities).contains("ROLE_");
  }

  @Configuration
  static class UnboundIdContainerWithUndefinedGroupRoleAttributeConfig implements DisposableBean {

    private UnboundIdContainer container;

    @Bean
    UnboundIdContainer ldapContainer() {
      this.container = new UnboundIdContainer("dc=springframework,dc=org",
              "classpath:test-server-with-undefined-group-role-attributes.ldif");
      this.container.setPort(0);
      return this.container;
    }

    @Bean
    ContextSource contextSource(UnboundIdContainer ldapContainer) {
      return new DefaultInfraSecurityContextSource(
              "ldap://127.0.0.1:" + ldapContainer.getPort() + "/dc=springframework,dc=org");
    }

    @Override
    public void destroy() {
      this.container.stop();
    }

  }

}

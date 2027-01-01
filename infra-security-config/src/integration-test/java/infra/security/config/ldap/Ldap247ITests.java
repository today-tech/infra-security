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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.ldap;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.DisposableBean;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;

import javax.naming.Name;
import javax.naming.ldap.LdapName;

import infra.ldap.core.support.BaseLdapNameAware;
import infra.ldap.core.support.BaseLdapPathBeanPostProcessor;
import infra.ldap.core.support.BaseLdapPathContextSource;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.authentication.AuthenticationManager;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.security.ldap.server.UnboundIdContainer;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(InfraTestContextExtension.class)
public class Ldap247ITests {

  public final InfraTestContext context = new InfraTestContext(this);

  @Autowired
  private LdapGroupDao ldapGroupDao;

  @Test
  public void verifyThatBasePathIsProperlyPopulated() {
    this.context.register(FromContextSourceConfig.class).autowire();
    assertThat(this.ldapGroupDao).isNotNull();
    assertThat(this.ldapGroupDao.getBasePath()).isNotNull();
  }

  @Configuration
  @EnableMethodSecurity
  @Import(BaseLdapServerConfig.class)
  static class FromContextSourceConfig {

    @Bean
    AuthenticationManager authenticationManager(BaseLdapPathContextSource contextSource) {
      LdapBindAuthenticationManagerFactory factory = new LdapBindAuthenticationManagerFactory(contextSource);
      factory.setUserDnPatterns("uid={0},ou=people");
      return factory.createAuthenticationManager();
    }

    @Bean
    static MethodSecurityExpressionHandler securityExpressionHandler(LdapGroupDao ldap) {
      return new MethodSecurityExpressionHandler(ldap);
    }

    @Bean
    static LdapGroupDao ldapGroupDao() {
      return new LdapGroupDao();
    }

    @Bean
    static BaseLdapPathBeanPostProcessor baseLdapPathBeanPostProcessor() {
      return new BaseLdapPathBeanPostProcessor();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class BaseLdapServerConfig implements DisposableBean {

    private UnboundIdContainer container;

    @Bean
    UnboundIdContainer ldapServer() {
      this.container = new UnboundIdContainer("dc=springframework,dc=org", "classpath:/test-server.ldif");
      this.container.setPort(0);
      return this.container;
    }

    @Bean
    BaseLdapPathContextSource contextSource(UnboundIdContainer container) {
      int port = container.getPort();
      return new DefaultInfraSecurityContextSource("ldap://localhost:" + port + "/dc=springframework,dc=org");
    }

    @Override
    public void destroy() {
      this.container.stop();
    }

  }

  static class MethodSecurityExpressionHandler extends DefaultMethodSecurityExpressionHandler {

    private final LdapGroupDao groupDao;

    MethodSecurityExpressionHandler(LdapGroupDao groupDao) {
      this.groupDao = groupDao;
    }

  }

  static class LdapGroupDao implements BaseLdapNameAware {

    private Name basePath;

    LdapGroupDao() {
      super();
    }

    Name getBasePath() {
      return this.basePath;
    }

    @Override
    public void setBaseLdapPath(LdapName baseLdapPath) {
      basePath = baseLdapPath;
    }
  }

}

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

package infra.security.config.annotation.authentication.configurers.ldap;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.core.authority.mapping.NullAuthoritiesMapper;
import infra.security.core.authority.mapping.SimpleAuthorityMapper;
import infra.security.ldap.DefaultInfraSecurityContextSource;
import infra.security.ldap.authentication.NullLdapAuthoritiesPopulator;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;
import infra.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

public class LdapAuthenticationProviderConfigurerTests {

  private LdapAuthenticationProviderConfigurer<AuthenticationManagerBuilder> configurer;

  @BeforeEach
  public void setUp() {
    this.configurer = new LdapAuthenticationProviderConfigurer<>();
  }

  // SEC-2557
  @Test
  public void getAuthoritiesMapper() throws Exception {
    assertThat(this.configurer.getAuthoritiesMapper()).isInstanceOf(SimpleAuthorityMapper.class);
    this.configurer.authoritiesMapper(new NullAuthoritiesMapper());
    assertThat(this.configurer.getAuthoritiesMapper()).isInstanceOf(NullAuthoritiesMapper.class);
  }

  @Test
  public void customAuthoritiesPopulator() throws Exception {
    assertThat((Object) ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isNull();
    this.configurer.ldapAuthoritiesPopulator(new NullLdapAuthoritiesPopulator());
    assertThat((Object) ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator"))
            .isInstanceOf(NullLdapAuthoritiesPopulator.class);
  }

  @Test
  public void configureWhenObjectPostProcessorThenAuthoritiesPopulatorIsPostProcessed() {
    LdapAuthoritiesPopulator populator = mock(LdapAuthoritiesPopulator.class);
    assertThat((Object) ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isNull();
    this.configurer.contextSource(new DefaultInfraSecurityContextSource("ldap://localhost:389"));
    this.configurer.addObjectPostProcessor(new ObjectPostProcessor<LdapAuthoritiesPopulator>() {
      @Override
      public <O extends LdapAuthoritiesPopulator> O postProcess(O object) {
        return (O) populator;
      }
    });
    ReflectionTestUtils.invokeMethod(this.configurer, "getLdapAuthoritiesPopulator");
    assertThat((Object) ReflectionTestUtils.getField(this.configurer, "ldapAuthoritiesPopulator")).isSameAs(populator);
  }

}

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

package infra.security.config.annotation.authentication;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.Arrays;
import java.util.Properties;

import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.annotation.Value;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.core.io.Resource;
import infra.security.authentication.AuthenticationEventPublisher;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.ProviderManager;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.dao.DaoAuthenticationProvider;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import infra.security.config.annotation.authentication.configuration.EnableGlobalAuthentication;
import infra.security.config.annotation.configuration.ObjectPostProcessorConfiguration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.crypto.password.NoOpPasswordEncoder;
import infra.security.crypto.password.PasswordEncoder;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers;
import infra.test.web.mock.MockMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class AuthenticationManagerBuilderTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired(required = false)
  MockMvc mockMvc;

  @Test
  public void buildWhenAddAuthenticationProviderThenDoesNotPerformRegistration() throws Exception {
    ObjectPostProcessor<Object> opp = mock(ObjectPostProcessor.class);
    AuthenticationProvider provider = mock(AuthenticationProvider.class);
    AuthenticationManagerBuilder builder = new AuthenticationManagerBuilder(opp);
    builder.authenticationProvider(provider);
    builder.build();
    verify(opp, never()).postProcess(provider);
  }

  @Test
  public void customAuthenticationEventPublisherWithWeb() throws Exception {
    ObjectPostProcessor<Object> opp = mock(ObjectPostProcessor.class);
    AuthenticationEventPublisher aep = mock(AuthenticationEventPublisher.class);
    given(opp.postProcess(any())).willAnswer((a) -> a.getArgument(0));
    AuthenticationManager am = new AuthenticationManagerBuilder(opp).authenticationEventPublisher(aep)
            .inMemoryAuthentication()
            .and()
            .build();
    assertThatExceptionOfType(AuthenticationException.class)
            .isThrownBy(() -> am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password")));
    verify(aep).publishAuthenticationFailure(any(), any());
  }

  @Test
  public void getAuthenticationManagerWhenGlobalPasswordEncoderBeanThenUsed() throws Exception {
    this.spring.register(PasswordEncoderGlobalConfig.class).autowire();
    AuthenticationManager manager = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    Authentication auth = manager
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    SecurityAssertions.assertThat(auth).name("user").hasAuthority("ROLE_USER");
  }

  @Test
  public void getAuthenticationManagerWhenProtectedPasswordEncoderBeanThenUsed() throws Exception {
    this.spring.register(PasswordEncoderGlobalConfig.class).autowire();
    AuthenticationManager manager = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    Authentication auth = manager
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    SecurityAssertions.assertThat(auth).name("user").hasAuthority("ROLE_USER");
  }

  @Test
  public void authenticationManagerWhenMultipleProvidersThenWorks() throws Exception {
    this.spring.register(MultiAuthenticationProvidersConfig.class).autowire();
    SecurityMockMvcResultMatchers.AuthenticatedMatcher user = authenticated().withUsername("user")
            .withRoles("USER");
    this.mockMvc.perform(formLogin()).andExpect(user);
    SecurityMockMvcResultMatchers.AuthenticatedMatcher admin = authenticated().withUsername("admin")
            .withRoles("USER", "ADMIN");
    this.mockMvc.perform(formLogin().user("admin")).andExpect(admin);
  }

  @Test
  public void buildWhenAuthenticationProviderThenIsConfigured() throws Exception {
    ObjectPostProcessor<Object> opp = mock(ObjectPostProcessor.class);
    AuthenticationProvider provider = mock(AuthenticationProvider.class);
    AuthenticationManagerBuilder builder = new AuthenticationManagerBuilder(opp);
    builder.authenticationProvider(provider);
    builder.build();
    assertThat(builder.isConfigured()).isTrue();
  }

  @Test
  public void buildWhenParentThenIsConfigured() throws Exception {
    ObjectPostProcessor<Object> opp = mock(ObjectPostProcessor.class);
    AuthenticationManager parent = mock(AuthenticationManager.class);
    AuthenticationManagerBuilder builder = new AuthenticationManagerBuilder(opp);
    builder.parentAuthenticationManager(parent);
    builder.build();
    assertThat(builder.isConfigured()).isTrue();
  }

  @Test
  public void buildWhenNotConfiguredThenIsConfiguredFalse() throws Exception {
    ObjectPostProcessor<Object> opp = mock(ObjectPostProcessor.class);
    AuthenticationManagerBuilder builder = new AuthenticationManagerBuilder(opp);
    builder.build();
    assertThat(builder.isConfigured()).isFalse();
  }

  public void buildWhenUserFromProperties() throws Exception {
    this.spring.register(UserFromPropertiesConfig.class).autowire();
    this.mockMvc.perform(formLogin().user("joe", "joespassword"))
            .andExpect(authenticated().withUsername("joe").withRoles("USER"));
  }

  @Configuration
  @EnableWebSecurity
  static class MultiAuthenticationProvidersConfig {

    @Autowired
    void configure(AuthenticationManagerBuilder auth) throws Exception {
      // @formatter:off
			auth
				.inMemoryAuthentication()
					.withUser(PasswordEncodedUser.user())
					.and()
				.inMemoryAuthentication()
					.withUser(PasswordEncodedUser.admin());
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PasswordEncoderGlobalConfig {

    @Autowired
    void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
      // @formatter:off
			auth
				.inMemoryAuthentication()
				.withUser("user").password("password").roles("USER");
			// @formatter:on
    }

    @Bean
    PasswordEncoder passwordEncoder() {
      return NoOpPasswordEncoder.getInstance();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PasswordEncoderConfig {

    @Autowired
    void configure(AuthenticationManagerBuilder auth) throws Exception {
      // @formatter:off
			auth
				.inMemoryAuthentication()
				.withUser("user").password("password").roles("USER");
			// @formatter:on
    }

    @Bean
    PasswordEncoder passwordEncoder() {
      return NoOpPasswordEncoder.getInstance();
    }

  }

  @Configuration
  @EnableGlobalAuthentication
  @Import(ObjectPostProcessorConfiguration.class)
  static class UserFromPropertiesConfig {

    @Value("classpath:infra/security/config/users.properties")
    Resource users;

    @Bean
    AuthenticationManager authenticationManager() throws Exception {
      return new ProviderManager(Arrays.asList(authenticationProvider()));
    }

    @Bean
    AuthenticationProvider authenticationProvider() throws Exception {
      return new DaoAuthenticationProvider(userDetailsService());
    }

    @Bean
    UserDetailsService userDetailsService() throws Exception {
      Properties properties = new Properties();
      properties.load(this.users.getInputStream());
      return new InMemoryUserDetailsManager(properties);
    }

  }

}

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

package infra.security.config.annotation.authentication.configuration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import infra.aop.framework.ProxyFactoryBean;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.context.annotation.Primary;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.security.access.annotation.Secured;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.AuthenticationEventPublisher;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.DefaultAuthenticationEventPublisher;
import infra.security.authentication.TestAuthentication;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.dao.DaoAuthenticationProvider;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.AlreadyBuiltException;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.configuration.ObjectPostProcessorConfiguration;
import infra.security.config.annotation.method.configuration.EnableMethodSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.users.AuthenticationTestConfiguration;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsPasswordService;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.crypto.bcrypt.BCryptPasswordEncoder;
import infra.security.crypto.password.PasswordEncoder;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

@ExtendWith(InfraTestContextExtension.class)
public class AuthenticationConfigurationTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired(required = false)
  private Service service;

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void orderingAutowiredOnEnableMethodSecurity() {
    this.spring
            .register(AuthenticationTestConfiguration.class, GlobalMethodSecurityAutowiredConfig.class,
                    ServicesConfig.class)
            .autowire();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
    this.service.run();
  }

  @Test
  public void orderingAutowiredOnEnableWebSecurity() {
    this.spring
            .register(AuthenticationTestConfiguration.class, WebSecurityConfig.class,
                    GlobalMethodSecurityAutowiredConfig.class, ServicesConfig.class)
            .autowire();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("user", "password", "ROLE_USER"));
    this.service.run();
  }

  @Test
  public void getAuthenticationManagerWhenNoAuthenticationThenNull() throws Exception {
    this.spring.register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class).autowire();
    assertThat(this.spring.getContext().getBean(AuthenticationConfiguration.class).getAuthenticationManager())
            .isNull();
  }

  @Test
  public void getAuthenticationManagerWhenNoOpGlobalAuthenticationConfigurerAdapterThenNull() throws Exception {
    this.spring
            .register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class,
                    NoOpGlobalAuthenticationConfigurerAdapter.class)
            .autowire();
    assertThat(this.spring.getContext().getBean(AuthenticationConfiguration.class).getAuthenticationManager())
            .isNull();
  }

  @Test
  public void getAuthenticationWhenGlobalAuthenticationConfigurerAdapterThenAuthenticates() throws Exception {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.unauthenticated("user",
            "password");
    this.spring
            .register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class,
                    UserGlobalAuthenticationConfigurerAdapter.class)
            .autowire();
    AuthenticationManager authentication = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    assertThat(authentication.authenticate(token).getName()).isEqualTo(token.getName());
  }

  @Test
  public void getAuthenticationWhenAuthenticationManagerBeanThenAuthenticates() throws Exception {
    UsernamePasswordAuthenticationToken token = UsernamePasswordAuthenticationToken.unauthenticated("user",
            "password");
    this.spring
            .register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class,
                    AuthenticationManagerBeanConfig.class)
            .autowire();
    AuthenticationManager authentication = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(authentication.authenticate(token)).willReturn(TestAuthentication.authenticatedUser());
    assertThat(authentication.authenticate(token).getName()).isEqualTo(token.getName());
  }

  @Test
  public void getAuthenticationWhenMultipleThenOrdered() throws Exception {
    this.spring
            .register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class,
                    AuthenticationManagerBeanConfig.class)
            .autowire();
    AuthenticationConfiguration config = this.spring.getContext().getBean(AuthenticationConfiguration.class);
    config.setGlobalAuthenticationConfigurers(Arrays.asList(new LowestOrderGlobalAuthenticationConfigurerAdapter(),
            new HighestOrderGlobalAuthenticationConfigurerAdapter(),
            new DefaultOrderGlobalAuthenticationConfigurerAdapter()));
  }

  @Test
  public void getAuthenticationWhenConfiguredThenBootNotTrigger() throws Exception {
    this.spring.register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class).autowire();
    AuthenticationConfiguration config = this.spring.getContext().getBean(AuthenticationConfiguration.class);
    config.setGlobalAuthenticationConfigurers(Arrays.asList(new ConfiguresInMemoryConfigurerAdapter(),
            new BootGlobalAuthenticationConfigurerAdapter()));
    AuthenticationManager authenticationManager = config.getAuthenticationManager();
    authenticationManager.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    assertThatExceptionOfType(AuthenticationException.class).isThrownBy(() -> authenticationManager
            .authenticate(UsernamePasswordAuthenticationToken.unauthenticated("boot", "password")));
  }

  @Test
  public void getAuthenticationWhenNotConfiguredThenBootTrigger() throws Exception {
    this.spring.register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class).autowire();
    AuthenticationConfiguration config = this.spring.getContext().getBean(AuthenticationConfiguration.class);
    config.setGlobalAuthenticationConfigurers(Arrays.asList(new BootGlobalAuthenticationConfigurerAdapter()));
    AuthenticationManager authenticationManager = config.getAuthenticationManager();
    authenticationManager.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("boot", "password"));
  }

  // gh-2531
  @Test
  public void getAuthenticationManagerWhenPostProcessThenUsesBeanClassLoaderOnProxyFactoryBean() throws Exception {
    this.spring.register(Sec2531Config.class).autowire();
    ObjectPostProcessor<Object> opp = this.spring.getContext().getBean(ObjectPostProcessor.class);
    given(opp.postProcess(any())).willAnswer((a) -> a.getArgument(0));
    AuthenticationConfiguration config = this.spring.getContext().getBean(AuthenticationConfiguration.class);
    config.getAuthenticationManager();
    verify(opp).postProcess(any(ProxyFactoryBean.class));
  }

  @Test
  public void getAuthenticationManagerWhenSec2822ThenCannotForceAuthenticationAlreadyBuilt() throws Exception {
    this.spring.register(Sec2822WebSecurity.class, Sec2822UseAuth.class, Sec2822Config.class).autowire();
    this.spring.getContext().getBean(AuthenticationConfiguration.class).getAuthenticationManager();
    // no exception
  }

  // sec-2868
  @Test
  public void getAuthenticationWhenUserDetailsServiceBeanThenAuthenticationManagerUsesUserDetailsServiceBean()
          throws Exception {
    this.spring.register(UserDetailsServiceBeanConfig.class).autowire();
    UserDetailsService uds = this.spring.getContext().getBean(UserDetailsService.class);
    AuthenticationManager am = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(uds.loadUserByUsername("user")).willReturn(PasswordEncodedUser.user(), PasswordEncodedUser.user());
    am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    assertThatExceptionOfType(AuthenticationException.class)
            .isThrownBy(() -> am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "invalid")));
  }

  @Test
  public void getAuthenticationWhenUserDetailsServiceAndPasswordEncoderBeanThenEncoderUsed() throws Exception {
    UserDetails user = new User("user", "$2a$10$FBAKClV1zBIOOC9XMXf3AO8RoGXYVYsfvUdoLxGkd/BnXEn4tqT3u",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    this.spring.register(UserDetailsServiceBeanWithPasswordEncoderConfig.class).autowire();
    UserDetailsService uds = this.spring.getContext().getBean(UserDetailsService.class);
    AuthenticationManager am = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(uds.loadUserByUsername("user")).willReturn(User.withUserDetails(user).build(),
            User.withUserDetails(user).build());
    am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    assertThatExceptionOfType(AuthenticationException.class)
            .isThrownBy(() -> am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "invalid")));
  }

  @Test
  public void getAuthenticationWhenUserDetailsServiceAndPasswordManagerThenManagerUsed() throws Exception {
    UserDetails user = new User("user", "{noop}password", AuthorityUtils.createAuthorityList("ROLE_USER"));
    this.spring.register(UserDetailsPasswordManagerBeanConfig.class).autowire();
    UserDetailsPasswordManagerBeanConfig.Manager manager = this.spring.getContext()
            .getBean(UserDetailsPasswordManagerBeanConfig.Manager.class);
    AuthenticationManager am = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(manager.loadUserByUsername("user")).willReturn(User.withUserDetails(user).build(),
            User.withUserDetails(user).build());
    given(manager.updatePassword(any(), any())).willReturn(user);
    am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
    verify(manager).updatePassword(eq(user), startsWith("{bcrypt}"));
  }

  @Test
  public void getAuthenticationWhenAuthenticationProviderAndUserDetailsBeanThenAuthenticationProviderUsed()
          throws Exception {
    this.spring.register(AuthenticationProviderBeanAndUserDetailsServiceConfig.class).autowire();
    AuthenticationProvider ap = this.spring.getContext().getBean(AuthenticationProvider.class);
    AuthenticationManager am = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(ap.supports(any())).willReturn(true);
    given(ap.authenticate(any())).willReturn(TestAuthentication.authenticatedUser());
    am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
  }

  // gh-3091
  @Test
  public void getAuthenticationWhenAuthenticationProviderBeanThenUsed() throws Exception {
    this.spring.register(AuthenticationProviderBeanConfig.class).autowire();
    AuthenticationProvider ap = this.spring.getContext().getBean(AuthenticationProvider.class);
    AuthenticationManager am = this.spring.getContext()
            .getBean(AuthenticationConfiguration.class)
            .getAuthenticationManager();
    given(ap.supports(any())).willReturn(true);
    given(ap.authenticate(any())).willReturn(TestAuthentication.authenticatedUser());
    am.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("user", "password"));
  }

  @Test
  public void EnableMethodSecurityWhenPreAuthorizeThenNoException() {
    this.spring.register(UsesPreAuthorizeMethodSecurityConfig.class, AuthenticationManagerBeanConfig.class)
            .autowire();
    // no exception
  }

  @Test
  public void EnableMethodSecurityWhenPreAuthorizeThenUsesMethodSecurityService() {
    this.spring
            .register(ServicesConfig.class, UsesPreAuthorizeMethodSecurityConfig.class,
                    AuthenticationManagerBeanConfig.class)
            .autowire();
    // no exception
  }

  @Test
  public void getAuthenticationManagerBeanWhenMultipleDefinedAndOnePrimaryThenNoException() throws Exception {
    this.spring.register(MultipleAuthenticationManagerBeanConfig.class).autowire();
    this.spring.getContext().getBeanFactory().getBean(AuthenticationConfiguration.class).getAuthenticationManager();
  }

  @Test
  public void getAuthenticationManagerWhenAuthenticationConfigurationSubclassedThenBuildsUsingBean()
          throws Exception {
    this.spring.register(AuthenticationConfigurationSubclass.class).autowire();
    AuthenticationManagerBuilder ap = this.spring.getContext().getBean(AuthenticationManagerBuilder.class);
    this.spring.getContext().getBean(AuthenticationConfiguration.class).getAuthenticationManager();
    assertThatExceptionOfType(AlreadyBuiltException.class).isThrownBy(ap::build);
  }

  @Test
  public void configureWhenDefaultsThenDefaultAuthenticationEventPublisher() {
    this.spring.register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class).autowire();
    AuthenticationManagerBuilder authenticationManagerBuilder = this.spring.getContext()
            .getBean(AuthenticationManagerBuilder.class);
    AuthenticationEventPublisher eventPublisher = (AuthenticationEventPublisher) ReflectionTestUtils
            .getField(authenticationManagerBuilder, "eventPublisher");
    assertThat(eventPublisher).isInstanceOf(DefaultAuthenticationEventPublisher.class);
  }

  @Test
  public void configureWhenCustomAuthenticationEventPublisherThenCustomAuthenticationEventPublisher() {
    this.spring
            .register(AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class,
                    CustomAuthenticationEventPublisherConfig.class)
            .autowire();
    AuthenticationManagerBuilder authenticationManagerBuilder = this.spring.getContext()
            .getBean(AuthenticationManagerBuilder.class);
    AuthenticationEventPublisher eventPublisher = (AuthenticationEventPublisher) ReflectionTestUtils
            .getField(authenticationManagerBuilder, "eventPublisher");
    assertThat(eventPublisher)
            .isInstanceOf(CustomAuthenticationEventPublisherConfig.MyAuthenticationEventPublisher.class);
  }

  @Configuration
  @EnableMethodSecurity(securedEnabled = true)
  static class GlobalMethodSecurityAutowiredConfig {

  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityConfig {

  }

  @Configuration
  static class NoOpGlobalAuthenticationConfigurerAdapter extends GlobalAuthenticationConfigurerAdapter {

  }

  @Configuration
  static class UserGlobalAuthenticationConfigurerAdapter extends GlobalAuthenticationConfigurerAdapter {

    @Override
    public void init(AuthenticationManagerBuilder auth) {
      auth.inMemoryAuthentication().withUser(PasswordEncodedUser.user());
    }

  }

  @Configuration
  static class AuthenticationManagerBeanConfig {

    AuthenticationManager authenticationManager = mock(AuthenticationManager.class);

    @Bean
    AuthenticationManager authenticationManager() {
      return this.authenticationManager;
    }

  }

  @Configuration
  static class ServicesConfig {

    @Bean
    Service service() {
      return new ServiceImpl();
    }

  }

  @Configuration
  static class CustomAuthenticationEventPublisherConfig {

    @Bean
    AuthenticationEventPublisher eventPublisher() {
      return new MyAuthenticationEventPublisher();
    }

    static class MyAuthenticationEventPublisher implements AuthenticationEventPublisher {

      @Override
      public void publishAuthenticationSuccess(Authentication authentication) {

      }

      @Override
      public void publishAuthenticationFailure(AuthenticationException exception, Authentication authentication) {

      }

    }

  }

  interface Service {

    void run();

  }

  static class ServiceImpl implements Service {

    @Override
    @Secured("ROLE_USER")
    public void run() {
    }

  }

  static class DefaultOrderGlobalAuthenticationConfigurerAdapter extends GlobalAuthenticationConfigurerAdapter {

    static List<Class<?>> inits = new ArrayList<>();
    static List<Class<?>> configs = new ArrayList<>();

    @Override
    public void init(AuthenticationManagerBuilder auth) {
      inits.add(getClass());
    }

    @Override
    public void configure(AuthenticationManagerBuilder auth) {
      configs.add(getClass());
    }

  }

  @Order(Ordered.LOWEST_PRECEDENCE)
  static class LowestOrderGlobalAuthenticationConfigurerAdapter
          extends DefaultOrderGlobalAuthenticationConfigurerAdapter {

  }

  @Order(Ordered.HIGHEST_PRECEDENCE)
  static class HighestOrderGlobalAuthenticationConfigurerAdapter
          extends DefaultOrderGlobalAuthenticationConfigurerAdapter {

  }

  static class ConfiguresInMemoryConfigurerAdapter extends GlobalAuthenticationConfigurerAdapter {

    @Override
    public void init(AuthenticationManagerBuilder auth) {
      // @formatter:off
			auth
				.inMemoryAuthentication()
					.withUser(PasswordEncodedUser.user());
			// @formatter:on
    }

  }

  @Order(Ordered.LOWEST_PRECEDENCE)
  static class BootGlobalAuthenticationConfigurerAdapter extends DefaultOrderGlobalAuthenticationConfigurerAdapter {

    @Override
    public void init(AuthenticationManagerBuilder auth) {
      auth.apply(new DefaultBootGlobalAuthenticationConfigurerAdapter());
    }

  }

  static class DefaultBootGlobalAuthenticationConfigurerAdapter
          extends DefaultOrderGlobalAuthenticationConfigurerAdapter {

    @Override
    public void configure(AuthenticationManagerBuilder auth) {
      if (auth.isConfigured()) {
        return;
      }
      UserDetails user = User.withUserDetails(PasswordEncodedUser.user()).username("boot").build();
      List<UserDetails> users = Arrays.asList(user);
      InMemoryUserDetailsManager inMemory = new InMemoryUserDetailsManager(users);
      DaoAuthenticationProvider provider = new DaoAuthenticationProvider(inMemory);
      auth.authenticationProvider(provider);
    }

  }

  @Configuration
  @Import(AuthenticationConfiguration.class)
  static class Sec2531Config {

    @Bean
    ObjectPostProcessor objectPostProcessor() {
      return mock(ObjectPostProcessor.class);
    }

    @Bean
    AuthenticationManager manager() {
      return null;
    }

  }

  @Configuration
  @Import(AuthenticationConfiguration.class)
  static class Sec2822Config {

  }

  @Configuration
  @EnableWebSecurity
  static class Sec2822WebSecurity {

    @Autowired
    void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
      auth.inMemoryAuthentication();
    }

  }

  @Configuration
  static class Sec2822UseAuth {

    @Autowired
    void useAuthenticationManager(AuthenticationConfiguration auth) throws Exception {
      auth.getAuthenticationManager();
    }

    // Ensures that Sec2822UseAuth is initialized before Sec2822WebSecurity
    // must have additional GlobalAuthenticationConfigurerAdapter to trigger SEC-2822
    @Bean
    static GlobalAuthenticationConfigurerAdapter bootGlobalAuthenticationConfigurerAdapter() {
      return new BootGlobalAuthenticationConfigurerAdapter();
    }

    static class BootGlobalAuthenticationConfigurerAdapter extends GlobalAuthenticationConfigurerAdapter {

    }

  }

  @Configuration
  @Import({ AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class })
  static class UserDetailsServiceBeanConfig {

    UserDetailsService uds = mock(UserDetailsService.class);

    @Bean
    UserDetailsService userDetailsService() {
      return this.uds;
    }

  }

  @Configuration
  @Import({ AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class })
  static class UserDetailsServiceBeanWithPasswordEncoderConfig {

    UserDetailsService uds = mock(UserDetailsService.class);

    @Bean
    UserDetailsService userDetailsService() {
      return this.uds;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
      return new BCryptPasswordEncoder();
    }

  }

  @Configuration
  @Import({ AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class })
  static class UserDetailsPasswordManagerBeanConfig {

    Manager manager = mock(Manager.class);

    @Bean
    UserDetailsService userDetailsService() {
      return this.manager;
    }

    interface Manager extends UserDetailsService, UserDetailsPasswordService {

    }

  }

  @Configuration
  @Import({ AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class })
  static class AuthenticationProviderBeanConfig {

    AuthenticationProvider provider = mock(AuthenticationProvider.class);

    @Bean
    AuthenticationProvider authenticationProvider() {
      return this.provider;
    }

  }

  @Configuration
  @Import({ AuthenticationConfiguration.class, ObjectPostProcessorConfiguration.class })
  static class AuthenticationProviderBeanAndUserDetailsServiceConfig {

    AuthenticationProvider provider = mock(AuthenticationProvider.class);

    UserDetailsService uds = mock(UserDetailsService.class);

    @Bean
    UserDetailsService userDetailsService() {
      return this.uds;
    }

    @Bean
    AuthenticationProvider authenticationProvider() {
      return this.provider;
    }

  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  static class UsesPreAuthorizeMethodSecurityConfig {

    @PreAuthorize("denyAll")
    void run() {
    }

  }

  @Configuration
  @EnableMethodSecurity(securedEnabled = true)
  static class UsesServiceMethodSecurityConfig {

    @Autowired
    Service service;

  }

  @Configuration
  @Import(AuthenticationConfiguration.class)
  static class MultipleAuthenticationManagerBeanConfig {

    @Bean
    @Primary
    AuthenticationManager manager1() {
      return mock(AuthenticationManager.class);
    }

    @Bean
    AuthenticationManager manager2() {
      return mock(AuthenticationManager.class);
    }

  }

  @Configuration
  static class AuthenticationConfigurationSubclass extends AuthenticationConfiguration {

  }

}

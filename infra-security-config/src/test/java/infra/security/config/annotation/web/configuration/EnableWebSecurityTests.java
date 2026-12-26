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

package infra.security.config.annotation.web.configuration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class EnableWebSecurityTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test
  public void loadConfigWhenChildConfigExtendsSecurityConfigThenSecurityConfigInherited() throws Exception {
    Appender<ILoggingEvent> appender = mockAppenderFor("Security Debugger");
    this.spring.register(ChildSecurityConfig.class).autowire();
    this.mockMvc.perform(get("/"));
    verify(appender, atLeastOnce()).doAppend(any(ILoggingEvent.class));
  }

  private Appender<ILoggingEvent> mockAppenderFor(String name) {
    Appender<ILoggingEvent> appender = mock(Appender.class);
    Logger logger = (Logger) LoggerFactory.getLogger(name);
    logger.setLevel(Level.DEBUG);
    logger.addAppender(appender);
    return appender;
  }

  // gh-14370
  @Test
  public void loadConfigWhenEnableWebMvcDebugConfigThenContextIsBuilt() {
    assertThatNoException().isThrownBy(() -> this.spring.register(EnableWebMvcDebugConfig.class).autowire());
  }

  @Test
  public void configureWhenEnableWebMvcThenAuthenticationPrincipalResolvable() throws Exception {
    this.spring.register(AuthenticationPrincipalConfig.class).autowire();
    this.mockMvc.perform(get("/").with(authentication(new TestingAuthenticationToken("user1", "password"))))
            .andExpect(content().string("user1"));
  }

  @Test
  public void securityFilterChainWhenEnableWebMvcThenAuthenticationPrincipalResolvable() throws Exception {
    this.spring.register(SecurityFilterChainAuthenticationPrincipalConfig.class).autowire();
    this.mockMvc.perform(get("/").with(authentication(new TestingAuthenticationToken("user1", "password"))))
            .andExpect(content().string("user1"));
  }

  @Test
  public void enableWebSecurityWhenNoConfigurationAnnotationThenBeanProxyingEnabled() {
    this.spring.register(BeanProxyEnabledByDefaultConfig.class).autowire();
    Child childBean = this.spring.getContext().getBean(Child.class);
    Parent parentBean = this.spring.getContext().getBean(Parent.class);
    assertThat(parentBean.getChild()).isSameAs(childBean);
  }

  @Test
  public void enableWebSecurityWhenProxyBeanMethodsFalseThenBeanProxyingDisabled() {
    this.spring.register(BeanProxyDisabledConfig.class).autowire();
    Child childBean = this.spring.getContext().getBean(Child.class);
    Parent parentBean = this.spring.getContext().getBean(Parent.class);
    assertThat(parentBean.getChild()).isNotSameAs(childBean);
  }

  // gh-17484
  @Test
  void configureWhenEnableWebSecuritySeparateFromSecurityFilterChainThenWires() {
    try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
      context.register(TestConfiguration.class, EnableWebSecurityConfiguration.class);
      context.refresh();
    }
  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity(debug = true)
  static class EnableWebMvcDebugConfig {

  }

  @Configuration
  static class ChildSecurityConfig extends DebugSecurityConfig {

  }

  @Configuration
  @EnableWebSecurity(debug = true)
  static class DebugSecurityConfig {

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class AuthenticationPrincipalConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

    @RestController
    static class AuthController {

      @GetMapping("/")
      String principal(@AuthenticationPrincipal String principal) {
        return principal;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class SecurityFilterChainAuthenticationPrincipalConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

    @RestController
    static class AuthController {

      @GetMapping("/")
      String principal(@AuthenticationPrincipal String principal) {
        return principal;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class BeanProxyEnabledByDefaultConfig {

    @Bean
    Child child() {
      return new Child();
    }

    @Bean
    Parent parent() {
      return new Parent(child());
    }

  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  static class BeanProxyDisabledConfig {

    @Bean
    Child child() {
      return new Child();
    }

    @Bean
    Parent parent() {
      return new Parent(child());
    }

  }

  static class Parent {

    private Child child;

    Parent(Child child) {
      this.child = child;
    }

    Child getChild() {
      return this.child;
    }

  }

  static class Child {

    Child() {
    }

  }

  @Configuration(proxyBeanMethods = false)
  static class TestConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @EnableWebSecurity
  @Configuration(proxyBeanMethods = false)
  static class EnableWebSecurityConfiguration {

  }

}

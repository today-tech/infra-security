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

package infra.security.test.web.support;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityConfiguration;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.context.DelegatingSecurityContextRepository;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@ExtendWith(MockitoExtension.class)
public class WebTestUtilsTests {

  @Mock
  private SecurityContextRepository contextRepo;

  @Mock
  private CsrfTokenRepository csrfRepo;

  private MockServerHttpExchange request;

  private ConfigurableApplicationContext context;

  @BeforeEach
  public void setup() {
    this.request = new MockServerHttpExchange();
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void getCsrfTokenRepositorytNoWac() {
    assertThat(WebTestUtils.getCsrfTokenRepository(this.request))
            .isInstanceOf(HttpSessionCsrfTokenRepository.class);
  }

  @Test
  public void getCsrfTokenRepositorytNoSecurity() {
    loadConfig(Config.class);
    assertThat(WebTestUtils.getCsrfTokenRepository(this.request))
            .isInstanceOf(HttpSessionCsrfTokenRepository.class);
  }

  @Test
  public void getCsrfTokenRepositorytSecurityNoCsrf() {
    loadConfig(SecurityNoCsrfConfig.class);
    assertThat(WebTestUtils.getCsrfTokenRepository(this.request))
            .isInstanceOf(HttpSessionCsrfTokenRepository.class);
  }

  @Test
  public void getCsrfTokenRepositorytSecurityCustomRepo() {
    CustomSecurityConfig.CONTEXT_REPO = this.contextRepo;
    CustomSecurityConfig.CSRF_REPO = this.csrfRepo;
    loadConfig(CustomSecurityConfig.class);
    assertThat(WebTestUtils.getCsrfTokenRepository(this.request)).isSameAs(this.csrfRepo);
  }

  // getSecurityContextRepository
  @Test
  public void getSecurityContextRepositoryNoWac() {
    assertThat(WebTestUtils.getSecurityContextRepository(this.request))
            .isInstanceOf(HttpSessionSecurityContextRepository.class);
  }

  @Test
  public void getSecurityContextRepositoryNoSecurity() {
    loadConfig(Config.class);
    assertThat(WebTestUtils.getSecurityContextRepository(this.request))
            .isInstanceOf(HttpSessionSecurityContextRepository.class);
  }

  @Test
  public void getSecurityContextRepositorySecurityNoCsrf() {
    loadConfig(SecurityNoCsrfConfig.class);
    assertThat(WebTestUtils.getSecurityContextRepository(this.request))
            .isInstanceOf(DelegatingSecurityContextRepository.class);
  }

  @Test
  public void getSecurityContextRepositorySecurityCustomRepo() {
    CustomSecurityConfig.CONTEXT_REPO = this.contextRepo;
    CustomSecurityConfig.CSRF_REPO = this.csrfRepo;
    loadConfig(CustomSecurityConfig.class);
    assertThat(WebTestUtils.getSecurityContextRepository(this.request)).isSameAs(this.contextRepo);
  }

  @Test
  public void setSecurityContextRepositoryWhenSecurityContextHolderFilter() {
    SecurityContextRepository expectedRepository = mock(SecurityContextRepository.class);
    loadConfig(SecurityContextHolderFilterConfig.class);
    // verify our configuration sets up to have SecurityContextHolderFilter and not
    // SecurityContextPersistenceFilter
    assertThat(WebTestUtils.findFilter(this.request, SecurityContextHolderFilter.class)).isNotNull();

    WebTestUtils.setSecurityContextRepository(this.request, expectedRepository);
    assertThat(WebTestUtils.getSecurityContextRepository(this.request)).isSameAs(expectedRepository);
  }

  @Test
  public void findFilterNoInfraSecurityFilterChainInContext() {
    loadConfig(NoSecurityConfig.class);
    CsrfFilter toFind = new CsrfFilter(new HttpSessionCsrfTokenRepository());
    FilterChainProxy infraSecurityFilterChain = new FilterChainProxy(
            new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE, toFind));
    this.request.setAttribute(WebSecurityConfiguration.DEFAULT_FILTER_NAME, infraSecurityFilterChain);
    assertThat(WebTestUtils.findFilter(this.request, toFind.getClass())).isEqualTo(toFind);
  }

  @Test
  public void findFilterExplicitWithSecurityFilterInContext() {
    loadConfig(SecurityConfigWithDefaults.class);
    CsrfFilter toFind = new CsrfFilter(new HttpSessionCsrfTokenRepository());
    FilterChainProxy infraSecurityFilterChain = new FilterChainProxy(
            new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE, toFind));
    this.request.setAttribute(WebSecurityConfiguration.DEFAULT_FILTER_NAME, infraSecurityFilterChain);
    assertThat(WebTestUtils.findFilter(this.request, toFind.getClass())).isSameAs(toFind);
  }

  private void loadConfig(Class<?> config) {
    AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
    context.register(config);
    context.refresh();
    this.context = context;
    this.request = new MockServerHttpExchange(context);
  }

  @Configuration
  static class Config {

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityNoCsrfConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.csrf((csrf) -> csrf.disable());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomSecurityConfig {

    static CsrfTokenRepository CSRF_REPO;
    static SecurityContextRepository CONTEXT_REPO;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.csrf((csrf) -> csrf
					.csrfTokenRepository(CSRF_REPO))
				.securityContext((context) -> context
					.securityContextRepository(CONTEXT_REPO));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PartialSecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatcher(pathPattern("/willnotmatchthis"));
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  static class NoSecurityConfig {

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfigWithDefaults {

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextHolderFilterConfig {

    @Bean
    DefaultSecurityFilterChain infraSecurityFilter(HttpSecurity http) throws Exception {
      http.securityContext((securityContext) -> {

      });
      return http.build();
    }

  }

}

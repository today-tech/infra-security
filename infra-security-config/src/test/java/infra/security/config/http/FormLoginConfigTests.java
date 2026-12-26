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

package infra.security.config.http;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.List;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.http.HttpStatus;
import infra.security.config.BeanIds;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.FilterChainProxy;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class FormLoginConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/FormLoginConfigTests";

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void getProtectedPageWhenFormLoginConfiguredThenRedirectsToDefaultLoginPage() throws Exception {
    this.spring.configLocations(this.xml("WithRequestMatcher")).autowire();
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void authenticateWhenDefaultTargetUrlConfiguredThenRedirectsAccordingly() throws Exception {
    this.spring.configLocations(this.xml("WithDefaultTargetUrl")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(redirectedUrl("/default"));
		// @formatter:on
  }

  @Test
  public void authenticateWhenConfiguredWithSpelThenRedirectsAccordingly() throws Exception {
    this.spring.configLocations(this.xml("UsingSpel")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(redirectedUrl(WebConfigUtilsTests.URL + "/default"));
		MockHttpRequestBuilder invalidPassword = post("/login")
				.param("username", "user")
				.param("password", "wrong")
				.with(csrf());
		this.mvc.perform(invalidPassword)
				.andExpect(redirectedUrl(WebConfigUtilsTests.URL + "/failure"));
		this.mvc.perform(get("/"))
				.andExpect(redirectedUrl(WebConfigUtilsTests.URL + "/login"));
		// @formatter:on
  }

  @Test
  public void autowireWhenLoginPageIsMisconfiguredThenDetects() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.configLocations(this.xml("NoLeadingSlashLoginPage")).autowire());
  }

  @Test
  public void autowireWhenDefaultTargetUrlIsMisconfiguredThenDetects() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.configLocations(this.xml("NoLeadingSlashDefaultTargetUrl")).autowire());
  }

  @Test
  public void authenticateWhenCustomHandlerBeansConfiguredThenInvokesAccordingly() throws Exception {
    this.spring.configLocations(this.xml("WithSuccessAndFailureHandlers")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(status().isIAmATeapot());
		MockHttpRequestBuilder invalidPassword = post("/login")
				.param("username", "user")
				.param("password", "wrong")
				.with(csrf());
		this.mvc.perform(invalidPassword)
				.andExpect(status().isIAmATeapot());
		// @formatter:on
  }

  @Test
  public void authenticateWhenCustomUsernameAndPasswordParametersThenSucceeds() throws Exception {
    this.spring.configLocations(this.xml("WithUsernameAndPasswordParameters")).autowire();
    this.mvc.perform(post("/login").param("xname", "user").param("xpass", "password").with(csrf()))
            .andExpect(redirectedUrl("/"));
  }

  @Test
  public void authenticateWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.spring.configLocations(this.xml("WithCustomSecurityContextHolderStrategy")).autowire();
    SecurityContextHolderStrategy strategy = this.spring.getContext().getBean(SecurityContextHolderStrategy.class);
    this.mvc.perform(post("/login").with(csrf())).andExpect(redirectedUrl("/login?error"));
    verify(strategy, atLeastOnce()).getContext();
  }

  /**
   * SEC-2919 - DefaultLoginGeneratingFilter incorrectly used if login-url="/login"
   */
  @Test
  public void autowireWhenCustomLoginPageIsSlashLoginThenNoDefaultLoginPageGeneratingFilterIsWired()
          throws Exception {
    this.spring.configLocations(this.xml("ForSec2919")).autowire();
    this.mvc.perform(get("/login")).andExpect(content().string("teapot"));
    assertThat(getFilter(this.spring.getContext(), DefaultLoginPageGeneratingFilter.class)).isNull();
  }

  @Test
  public void authenticateWhenCsrfIsEnabledThenRequiresToken() throws Exception {
    this.spring.configLocations(this.xml("WithCsrfEnabled")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(loginRequest)
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void authenticateWhenCsrfIsDisabledThenDoesNotRequireToken() throws Exception {
    this.spring.configLocations(this.xml("WithCsrfDisabled")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(loginRequest)
				.andExpect(status().isFound());
		// @formatter:on
  }

  /**
   * SEC-3147: authentication-failure-url should be contained "error" parameter if
   * login-page="/login"
   */
  @Test
  public void authenticateWhenLoginPageIsSlashLoginAndAuthenticationFailsThenRedirectContainsErrorParameter()
          throws Exception {
    this.spring.configLocations(this.xml("ForSec3147")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "wrong")
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
  }

  private Filter getFilter(ApplicationContext context, Class<? extends Filter> filterClass) {
    FilterChainProxy filterChain = context.getBean(BeanIds.FILTER_CHAIN_PROXY, FilterChainProxy.class);
    List<Filter> filters = filterChain.getFilters("/any");
    for (Filter filter : filters) {
      if (filter.getClass() == filterClass) {
        return filter;
      }
    }
    return null;
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  @RestController
  public static class LoginController {

    @GetMapping("/login")
    public String ok() {
      return "teapot";
    }

  }

  public static class TeapotAuthenticationHandler
          implements AuthenticationSuccessHandler, AuthenticationFailureHandler {

    @Override
    public void onAuthenticationFailure(ServerHttpExchange request,
            AuthenticationException exception) {
      request.setStatus(HttpStatus.I_AM_A_TEAPOT.value());
    }

    @Override
    public void onAuthenticationSuccess(ServerHttpExchange request,
            Authentication authentication) {
      request.setStatus(HttpStatus.I_AM_A_TEAPOT.value());
    }

  }

}

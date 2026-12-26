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

package infra.security.test.web.servlet.request;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizersCsrfTests.Config.TheController;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.CsrfTokenRequestHandler;
import infra.security.web.csrf.DeferredCsrfToken;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import infra.session.Session;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.filter.GenericFilterBean;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import jakarta.servlet.http.HttpServletRequestWrapper;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestCustomizersCsrfTests {

  @Autowired
  ApplicationContext wac;

  @Autowired
  TheController controller;

  @Autowired
  FilterChainProxy infraSecurityFilterChain;

  MockMvc mockMvc;

  @BeforeEach
  public void setup() {
    // @formatter:off
		this.mockMvc = MockMvcBuilders
			.webAppContextSetup(this.wac)
			.apply(infraSecurity())
			.build();
		// @formatter:on
  }

  // gh-3881
  @Test
  public void csrfWithStandalone() throws Exception {
    // @formatter:off
		this.mockMvc = MockMvcBuilders
				.standaloneSetup(this.controller)
				.apply(infraSecurity(this.infraSecurityFilterChain))
				.build();
		this.mockMvc.perform(post("/").with(csrf()))
			.andExpect(status().is2xxSuccessful())
			.andExpect(csrfAsParam());
		// @formatter:on
  }

  @Test
  public void csrfWithParam() throws Exception {
    // @formatter:off
		this.mockMvc.perform(post("/").with(csrf()))
			.andExpect(status().is2xxSuccessful())
			.andExpect(csrfAsParam());
		// @formatter:on
  }

  @Test
  public void csrfWithHeader() throws Exception {
    // @formatter:off
		this.mockMvc.perform(post("/").with(csrf().asHeader()))
			.andExpect(status().is2xxSuccessful())
			.andExpect(csrfAsHeader());
		// @formatter:on
  }

  @Test
  public void csrfWithInvalidParam() throws Exception {
    // @formatter:off
		this.mockMvc.perform(post("/").with(csrf().useInvalidToken()))
			.andExpect(status().isForbidden())
			.andExpect(csrfAsParam());
		// @formatter:on
  }

  @Test
  public void csrfWithInvalidHeader() throws Exception {
    // @formatter:off
		this.mockMvc.perform(post("/").with(csrf().asHeader().useInvalidToken()))
			.andExpect(status().isForbidden())
			.andExpect(csrfAsHeader());
		// @formatter:on
  }

  // SEC-3097
  @Test
  public void csrfWithWrappedRequest() throws Exception {
    // @formatter:off
		this.mockMvc = MockMvcBuilders
				.webAppContextSetup(this.wac)
				.addFilter(new SessionRepositoryFilter())
				.apply(infraSecurity())
				.build();
		this.mockMvc.perform(post("/").with(csrf()))
				.andExpect(status().is2xxSuccessful())
				.andExpect(csrfAsParam());
		// @formatter:on
  }

  // gh-4016
  @Test
  public void csrfWhenUsedThenDoesNotImpactOriginalRepository() throws Exception {
    // @formatter:off
		this.mockMvc.perform(post("/").with(csrf()));
		MockRequest request = new MockRequest();
		MockResponse response = new MockResponse();
		HttpSessionCsrfTokenRepository repo = new HttpSessionCsrfTokenRepository();
		CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
		DeferredCsrfToken deferredCsrfToken = repo.loadDeferredToken(request, response);
		handler.handle(request, response, deferredCsrfToken);
		CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
		MockHttpRequestBuilder requestWithCsrf = post("/")
			.param(token.getParameterName(), token.getToken())
			.session((MockSession) request.getSession());
		this.mockMvc.perform(requestWithCsrf)
			.andExpect(status().isOk());
		// @formatter:on
  }

  public static ResultMatcher csrfAsParam() {
    return new CsrfParamResultMatcher();
  }

  public static ResultMatcher csrfAsHeader() {
    return new CsrfHeaderResultMatcher();
  }

  static class CsrfParamResultMatcher implements ResultMatcher {

    @Override
    public void match(MvcResult result) {
      MockRequest request = result.getRequest();
      assertThat(request.getParameter("_csrf")).isNotNull();
      assertThat(request.getHeader("X-CSRF-TOKEN")).isNull();
    }

  }

  static class CsrfHeaderResultMatcher implements ResultMatcher {

    @Override
    public void match(MvcResult result) {
      MockRequest request = result.getRequest();
      assertThat(request.getParameter("_csrf")).isNull();
      assertThat(request.getHeader("X-CSRF-TOKEN")).isNotNull();
    }

  }

  static class SessionRepositoryFilter extends GenericFilterBean {

    @Override
    public void doFilter(ServerHttpExchange request,
            FilterChain filterChain) throws Exception {
      filterChain.doFilter(new SessionRequestWrapper(request), response);
    }

    static class SessionRequestWrapper extends HttpServletRequestWrapper {

      Session session = new MockSession();

      SessionRequestWrapper(ServerHttpExchange request) {
        super(request);
      }

      @Override
      public Session getSession(boolean create) {
        return this.session;
      }

      @Override
      public Session getSession() {
        return this.session;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class Config {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

    @RestController
    static class TheController {

      @RequestMapping("/")
      String index() {
        return "Hi";
      }

    }

  }

}

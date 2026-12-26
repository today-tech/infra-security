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

import java.net.URI;
import java.util.List;

import infra.beans.factory.annotation.Autowired;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.test.web.servlet.RequestCacheResultMatcher;
import infra.security.test.web.support.WebTestUtils;
import infra.security.web.FilterChainProxy;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.security.web.util.matcher.RequestMatcher;
import infra.stereotype.Controller;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.ResponseBody;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.delete;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.head;
import static infra.test.web.mock.request.MockMvcRequestBuilders.options;
import static infra.test.web.mock.request.MockMvcRequestBuilders.patch;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.request.MockMvcRequestBuilders.put;
import static infra.test.web.mock.request.MockMvcRequestBuilders.request;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class CsrfConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/CsrfConfigTests";

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void postWhenDefaultConfigurationThenForbiddenSinceCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(post("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void putWhenDefaultConfigurationThenForbiddenSinceCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(put("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void patchWhenDefaultConfigurationThenForbiddenSinceCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(patch("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void deleteWhenDefaultConfigurationThenForbiddenSinceCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(delete("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void invalidWhenDefaultConfigurationThenForbiddenSinceCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(request("INVALID", new URI("/csrf")))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void getWhenDefaultConfigurationThenCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(get("/csrf"))
				.andExpect(csrfInBody());
		// @formatter:on
  }

  @Test
  public void headWhenDefaultConfigurationThenCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(head("/csrf-in-header"))
				.andExpect(csrfInHeader());
		// @formatter:on
  }

  @Test
  public void traceWhenDefaultConfigurationThenCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    MockMvc traceEnabled = MockMvcBuilders.webAppContextSetup(this.infra.getContext())
            .apply(infraSecurity())
            .build();
    traceEnabled.perform(request(HttpMethod.TRACE, "/csrf-in-header"))
            .andExpect(csrfInHeader());
  }

  @Test
  public void optionsWhenDefaultConfigurationThenCsrfIsEnabled() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    // @formatter:off
		this.mvc.perform(options("/csrf-in-header"))
				.andExpect(csrfInHeader());
		// @formatter:on
  }

  @Test
  public void postWhenCsrfDisabledThenRequestAllowed() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfDisabled")).autowire();
    // @formatter:off
		this.mvc.perform(post("/ok"))
				.andExpect(status().isOk());
		// @formatter:on
    assertThat(getFilter(this.infra, CsrfFilter.class)).isNull();
  }

  @Test
  public void postWhenCsrfElementEnabledThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(post("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void putWhenCsrfElementEnabledThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(put("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void patchWhenCsrfElementEnabledThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(patch("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void deleteWhenCsrfElementEnabledThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(delete("/csrf"))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void invalidWhenCsrfElementEnabledThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(request("INVALID", new URI("/csrf")))
				.andExpect(status().isForbidden())
				.andExpect(csrfCreated());
		// @formatter:on
  }

  @Test
  public void getWhenCsrfElementEnabledThenOk() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(get("/csrf"))
				.andExpect(csrfInBody());
		// @formatter:on
  }

  @Test
  public void headWhenCsrfElementEnabledThenOk() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(head("/csrf-in-header"))
				.andExpect(csrfInHeader());
		// @formatter:on
  }

  @Test
  public void traceWhenCsrfElementEnabledThenOk() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		MockMvc traceEnabled = MockMvcBuilders.webAppContextSetup(this.infra.getContext())
				.apply(infraSecurity())
				.build();
		// @formatter:on
    traceEnabled.perform(request(HttpMethod.TRACE, "/csrf-in-header")).andExpect(csrfInHeader());
  }

  @Test
  public void optionsWhenCsrfElementEnabledThenOk() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfEnabled")).autowire();
    // @formatter:off
		this.mvc.perform(options("/csrf-in-header"))
				.andExpect(csrfInHeader());
		// @formatter:on
  }

  @Test
  public void postWhenUsingCsrfAndCustomAccessDeniedHandlerThenTheHandlerIsAppropriatelyEngaged() throws Exception {
    this.infra.configLocations(this.xml("WithAccessDeniedHandler"), this.xml("shared-access-denied-handler"))
            .autowire();
    // @formatter:off
		this.mvc.perform(post("/ok"))
				.andExpect(status().isIAmATeapot());
		// @formatter:on
  }

  @Test
  public void getWhenUsingCsrfAndCustomRequestAttributeThenSetUsingCsrfAttrName() throws Exception {
    this.infra.configLocations(this.xml("WithRequestAttrName")).autowire();
    // @formatter:off
		MvcResult result = this.mvc.perform(get("/ok")).andReturn();
		assertThat(result.getRequest().getAttribute("csrf-attribute-name")).isInstanceOf(CsrfToken.class);
		// @formatter:on
  }

  @Test
  public void postWhenUsingCsrfAndXorCsrfTokenRequestAttributeHandlerThenOk() throws Exception {
    this.infra.configLocations(this.xml("WithXorCsrfTokenRequestAttributeHandler"), this.xml("shared-controllers"))
            .autowire();
    // @formatter:off
		MvcResult mvcResult = this.mvc.perform(get("/ok"))
				.andExpect(status().isOk())
				.andReturn();
		MockSession session = (MockSession) mvcResult.getRequest().getSession();
		MockHttpRequestBuilder ok = post("/ok")
				.with(csrf())
				.session(session);
		this.mvc.perform(ok).andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void postWhenUsingCsrfAndXorCsrfTokenRequestAttributeHandlerWithRawTokenThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("WithXorCsrfTokenRequestAttributeHandler"), this.xml("shared-controllers"))
            .autowire();
    // @formatter:off
		MvcResult mvcResult = this.mvc.perform(get("/csrf"))
				.andExpect(status().isOk())
				.andReturn();
		MockRequest request = mvcResult.getRequest();
		MockSession session = (MockSession) request.getSession();
		CsrfTokenRepository repository = WebTestUtils.getCsrfTokenRepository(mvcResult.getContext());
		CsrfToken csrfToken = repository.loadToken(mvcResult.getContext());
		MockHttpRequestBuilder ok = post("/ok")
				.header(csrfToken.getHeaderName(), csrfToken.getToken())
				.session(session);
		this.mvc.perform(ok).andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void postWhenUsingCsrfAndXorCsrfTokenRequestAttributeHandlerThenCsrfAuthenticationStrategyUses()
          throws Exception {
    this.infra.configLocations(this.xml("WithXorCsrfTokenRequestAttributeHandler"), this.xml("shared-controllers"))
            .autowire();
    // @formatter:off
		MvcResult mvcResult1 = this.mvc.perform(get("/csrf"))
				.andExpect(status().isOk())
				.andReturn();
		// @formatter:on
    MockRequest request1 = mvcResult1.getRequest();
    MockSession session = (MockSession) request1.getSession();
    CsrfTokenRepository repository = WebTestUtils.getCsrfTokenRepository(mvcResult1.getContext());
    // @formatter:off
		MockHttpRequestBuilder login = post("/login")
			.param("username", "user")
			.param("password", "password")
			.session(session)
			.with(csrf());
		this.mvc.perform(login)
			.andExpect(status().is3xxRedirection())
			.andExpect(redirectedUrl("/"));
		// @formatter:on
    assertThat(repository.loadToken(mvcResult1.getContext())).isNull();
    // @formatter:off
		MvcResult mvcResult2 = this.mvc.perform(get("/csrf").session(session))
			.andExpect(status().isOk())
			.andReturn();
		// @formatter:on
    MockRequest request2 = mvcResult2.getRequest();
    CsrfToken csrfToken = repository.loadToken(mvcResult1.getContext());
    CsrfToken csrfTokenAttribute = (CsrfToken) request2.getAttribute(CsrfToken.class.getName());
    assertThat(csrfTokenAttribute).isNotNull();
    assertThat(csrfTokenAttribute.getToken()).isNotBlank();
    assertThat(csrfTokenAttribute.getToken()).isNotEqualTo(csrfToken.getToken());
  }

  @Test
  public void postWhenHasCsrfTokenButSessionExpiresThenRequestIsCancelledAfterSuccessfulAuthentication()
          throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // simulates a request that has no authentication (e.g. session time-out)
    MvcResult result = this.mvc.perform(post("/authenticated").with(csrf()))
            .andExpect(redirectedUrl("/login"))
            .andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    // if the request cache is consulted, then it will redirect back to /some-url,
    // which we don't want
    // @formatter:off
		MockHttpRequestBuilder login = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		this.mvc.perform(login)
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void getWhenHasCsrfTokenButSessionExpiresThenRequestIsRememeberedAfterSuccessfulAuthentication()
          throws Exception {
    this.infra.configLocations(this.xml("CsrfEnabled")).autowire();
    // simulates a request that has no authentication (e.g. session time-out)
    MvcResult result = this.mvc.perform(get("/authenticated")).andExpect(redirectedUrl("/login")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    // if the request cache is consulted, then it will redirect back to /some-url,
    // which we do want
    // @formatter:off
		MockHttpRequestBuilder login = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		this.mvc.perform(login)
				.andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
		// @formatter:on
  }

  /**
   * SEC-2422: csrf expire CSRF token and session-management invalid-session-url
   */
  @Test
  public void postWhenUsingCsrfAndCustomSessionManagementAndNoSessionThenStillRedirectsToInvalidSessionUrl()
          throws Exception {
    this.infra.configLocations(this.xml("WithSessionManagement")).autowire();
    // @formatter:off
		MockHttpRequestBuilder postToOk = post("/ok")
				.param("_csrf", "abc");
		MvcResult result = this.mvc.perform(postToOk)
				.andExpect(redirectedUrl("/error/sessionError"))
				.andReturn();
		MockSession session = (MockSession) result.getRequest().getSession();
		this.mvc.perform(post("/csrf").session(session))
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void requestWhenUsingCustomRequestMatcherConfiguredThenAppliesAccordingly() throws Exception {
    InfraTestContext context = this.infra.configLocations(this.xml("shared-controllers"),
            this.xml("WithRequestMatcher"), this.xml("mock-request-matcher"));
    context.autowire();
    RequestMatcher matcher = context.getContext().getBean(RequestMatcher.class);
    given(matcher.matches(any(ServerHttpExchange.class))).willReturn(false);
    // @formatter:off
		this.mvc.perform(post("/ok"))
				.andExpect(status().isOk());
		// @formatter:on
    given(matcher.matches(any(ServerHttpExchange.class))).willReturn(true);
    // @formatter:off
		this.mvc.perform(get("/ok"))
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void getWhenDefaultConfigurationThenSessionNotImmediatelyCreated() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    // @formatter:off
		MvcResult result = this.mvc.perform(get("/ok"))
				.andExpect(status().isOk()).andReturn();
		// @formatter:on
    assertThat(result.getRequest().getSession(false)).isNull();
  }

  @Test
  @WithMockUser
  public void postWhenCsrfMismatchesThenForbidden() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    MvcResult result = this.mvc.perform(get("/ok")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    // @formatter:off
		MockHttpRequestBuilder postOk = post("/ok")
				.session(session)
				.with(csrf().useInvalidToken());
		this.mvc.perform(postOk)
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void loginWhenDefaultConfigurationThenCsrfCleared() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    MvcResult result = this.mvc.perform(get("/csrf")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		this.mvc.perform(loginRequest)
				.andExpect(status().isFound());
		this.mvc.perform(get("/csrf").session(session))
				.andExpect(csrfChanged(result));
		// @formatter:on
  }

  @Test
  public void logoutWhenDefaultConfigurationThenCsrfCleared() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("AutoConfig")).autowire();
    MvcResult result = this.mvc.perform(get("/csrf")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession();
    // @formatter:off
		this.mvc.perform(post("/logout").session(session).with(csrf()))
				.andExpect(status().isFound());
		this.mvc.perform(get("/csrf").session(session))
				.andExpect(csrfChanged(result));
		// @formatter:on
  }

  /**
   * SEC-2495: csrf disables logout on GET
   */
  @Test
  @WithMockUser
  public void logoutWhenDefaultConfigurationThenDisabled() throws Exception {
    this.infra.configLocations(this.xml("shared-controllers"), this.xml("CsrfEnabled")).autowire();
    // renders form to log out but does not perform a redirect
    // @formatter:off
		this.mvc.perform(get("/logout"))
				.andExpect(status().isOk());
		// @formatter:on
    // still logged in
    // @formatter:off
		this.mvc.perform(get("/authenticated"))
				.andExpect(status().isOk());
		// @formatter:on
  }

  private <T extends Filter> T getFilter(InfraTestContext context, Class<T> type) {
    FilterChainProxy chain = context.getContext().getBean(FilterChainProxy.class);
    List<Filter> filters = chain.getFilters("/any");
    for (Filter filter : filters) {
      if (type.isAssignableFrom(filter.getClass())) {
        return (T) filter;
      }
    }
    return null;
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  ResultMatcher csrfChanged(MvcResult first) {
    return (second) -> {
      assertThat(first).isNotNull();
      assertThat(second).isNotNull();
      assertThat(first.getResponse().getContentAsString())
              .isNotEqualTo(second.getResponse().getContentAsString());
    };
  }

  ResultMatcher csrfCreated() {
    return new CsrfCreatedResultMatcher();
  }

  ResultMatcher csrfInHeader() {
    return new CsrfReturnedResultMatcher((result) -> result.getResponse().getHeader("X-CSRF-TOKEN"));
  }

  ResultMatcher csrfInBody() {
    return new CsrfReturnedResultMatcher((result) -> result.getResponse().getContentAsString());
  }

  @Controller
  public static class RootController {

    @RequestMapping(value = "/csrf-in-header",
            method = { HttpMethod.HEAD, HttpMethod.TRACE, HttpMethod.OPTIONS })
    @ResponseBody
    String csrfInHeaderAndBody(CsrfToken token, MockResponse response) {
      response.setHeader(token.getHeaderName(), token.getToken());
      return csrfInBody(token);
    }

    @RequestMapping(value = "/csrf",
            method = { HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE,
                    HttpMethod.GET })
    @ResponseBody
    String csrfInBody(CsrfToken token) {
      return token.getToken();
    }

    @RequestMapping(value = "/ok", method = { HttpMethod.POST, HttpMethod.GET })
    @ResponseBody
    String ok() {
      return "ok";
    }

    @GetMapping("/authenticated")
    @ResponseBody
    String authenticated() {
      return "authenticated";
    }

  }

  private static class TeapotAccessDeniedHandler implements AccessDeniedHandler {

    @Override
    public void handle(ServerHttpExchange request,
            AccessDeniedException accessDeniedException) {
      request.setStatus(HttpStatus.I_AM_A_TEAPOT.value());
    }

  }

  @FunctionalInterface
  interface ExceptionalFunction<IN, OUT> {

    OUT apply(IN in) throws Exception;

  }

  static class CsrfCreatedResultMatcher implements ResultMatcher {

    @Override
    public void match(MvcResult result) {
      CsrfToken token = WebTestUtils.getCsrfTokenRepository(result.getContext()).loadToken(result.getContext());
      assertThat(token).isNotNull();
    }

  }

  static class CsrfReturnedResultMatcher implements ResultMatcher {

    ExceptionalFunction<MvcResult, String> token;

    CsrfReturnedResultMatcher(ExceptionalFunction<MvcResult, String> token) {
      this.token = token;
    }

    @Override
    public void match(MvcResult result) throws Exception {
      MockRequest request = result.getRequest();
      CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
      assertThat(token).isNotNull();
      assertThat(token.getToken()).isEqualTo(this.token.apply(result));
    }

  }

}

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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpHeaders;
import infra.http.MediaType;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.userdetails.User;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.test.web.servlet.RequestCacheResultMatcher;
import infra.security.web.SecurityFilterChain;
import infra.security.web.savedrequest.NullRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.RequestCacheAwareFilter;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.RequestBuilder;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.request.MockMultipartHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockMemoryFilePart;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.multipart;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link RequestCacheConfigurer}
 *
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class RequestCacheConfigurerTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnExceptionTranslationFilter() {
    this.infra.register(ObjectPostProcessorConfig.class, DefaultSecurityConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(RequestCacheAwareFilter.class));
  }

  @Test
  public void getWhenInvokingExceptionHandlingTwiceThenOriginalEntryPointUsed() throws Exception {
    this.infra.register(InvokeTwiceDoesNotOverrideConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(InvokeTwiceDoesNotOverrideConfig.requestCache).getMatchingRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void getWhenBookmarkedUrlIsFaviconIcoThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/favicon.ico"))
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    // ignores favicon.ico
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  @Test
  public void getWhenBookmarkedUrlIsFaviconPngThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/favicon.png"))
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    // ignores favicon.png
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  // SEC-2321
  @Test
  public void getWhenBookmarkedRequestIsApplicationJsonThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    // ignores application/json
    // This is desirable since JSON requests are typically not invoked directly from
    // the browser and we don't want the browser to replay them
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  // SEC-2321
  @Test
  public void getWhenBookmarkedRequestIsXRequestedWithThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder xRequestedWith = get("/messages")
				.header("X-Requested-With", "XMLHttpRequest");
		MockSession session = (MockSession) this.mvc
				.perform(xRequestedWith)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
    // This is desirable since XHR requests are typically not invoked directly from
    // the browser and we don't want the browser to replay them
  }

  @Test
  public void getWhenBookmarkedRequestIsTextEventStreamThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header(HttpHeaders.ACCEPT,
            MediaType.TEXT_EVENT_STREAM);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    // ignores text/event-stream
    // This is desirable since event-stream requests are typically not invoked
    // directly from the browser and we don't want the browser to replay them
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  @Test
  public void getWhenBookmarkedRequestIsWebSocketThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header("Upgrade", "websocket");
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    // ignores websocket
    // This is desirable since websocket requests are typically not invoked
    // directly from the browser and we don't want the browser to replay them
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  // gh-19128
  @Test
  public void getWhenBuilderBeanWithBasePathThenSavedRequestMatcherIgnoresBasePath() throws Exception {
    this.infra.register(RequestCacheBuilderBeanConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void getWhenBookmarkedRequestIsAllMediaTypeThenPostAuthenticationRemembers() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header(HttpHeaders.ACCEPT, MediaType.ALL);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void getWhenBookmarkedRequestIsTextHtmlThenPostAuthenticationRemembers() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockHttpRequestBuilder request = get("/messages").header(HttpHeaders.ACCEPT, MediaType.TEXT_HTML);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void getWhenBookmarkedRequestIsChromeThenPostAuthenticationRemembers() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/messages")
				.header(HttpHeaders.ACCEPT, "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8");
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void getWhenBookmarkedRequestIsRequestedWithAndroidThenPostAuthenticationRemembers() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/messages")
				.header("X-Requested-With", "com.android");
		MockSession session = (MockSession) this.mvc.perform(request)
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  // gh-6102
  @Test
  public void getWhenRequestCacheIsDisabledThenExceptionTranslationFilterDoesNotStoreRequest() throws Exception {
    this.infra.register(RequestCacheDisabledConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/bob"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  // SEC-7060
  @Test
  public void postWhenRequestIsMultipartThenPostAuthenticationRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class).autowire();
    MockMemoryFilePart aFile = new MockMemoryFilePart("aFile", "A_FILE".getBytes());
    MockMultipartHttpRequestBuilder request = multipart("/upload").file(aFile);
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(request)
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  @Test
  public void getWhenRequestCacheIsDisabledInLambdaThenExceptionTranslationFilterDoesNotStoreRequest()
          throws Exception {
    this.infra.register(RequestCacheDisabledInLambdaConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/bob"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  @Test
  public void getWhenRequestCacheInLambdaThenRedirectedToCachedPage() throws Exception {
    this.infra.register(RequestCacheInLambdaConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/bob"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(RequestCacheResultMatcher.redirectToCachedRequest());
  }

  @Test
  public void getWhenCustomRequestCacheInLambdaThenCustomRequestCacheUsed() throws Exception {
    this.infra.register(CustomRequestCacheInLambdaConfig.class, DefaultSecurityConfig.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("/bob"))
				.andReturn()
				.getRequest()
				.getSession();
		// @formatter:on
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  @Test
  public void getWhenPathPatternFactoryBeanThenFaviconIcoRedirectsToRoot() throws Exception {
    this.infra.register(RequestCacheDefaultsConfig.class, DefaultSecurityConfig.class, PathPatternFactoryBeanConfig.class)
            .autowire();
    MockSession session = (MockSession) this.mvc.perform(get("/favicon.ico"))
            .andExpect(redirectedUrl("/login"))
            .andReturn()
            .getRequest()
            .getSession();
    // ignores favicon.ico
    this.mvc.perform(formLogin(session)).andExpect(redirectedUrl("/"));
  }

  private static RequestBuilder formLogin(MockSession session) {
    return post("/login")
            .param("username", "user")
            .param("password", "password")
            .session(session)
            .with(csrf());
  }

  @Configuration
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    static ObjectPostProcessor<Object> objectPostProcessor = spy(ReflectingObjectPostProcessor.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.requestCache(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    static ObjectPostProcessor<Object> objectPostProcessor() {
      return objectPostProcessor;
    }

  }

  static class ReflectingObjectPostProcessor implements ObjectPostProcessor<Object> {

    @Override
    public <O> O postProcess(O object) {
      return object;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class InvokeTwiceDoesNotOverrideConfig {

    static RequestCache requestCache = mock(RequestCache.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.requestCache((cache) -> cache
					.requestCache(requestCache))
				.requestCache(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheDefaultsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  // gh-19128
  @Configuration
  @EnableWebSecurity
  static class RequestCacheBuilderBeanConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.formLogin(withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheDisabledConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.formLogin(Customizer.withDefaults())
				.requestCache(RequestCacheConfigurer::disable);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheDisabledInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.formLogin(withDefaults())
				.requestCache(RequestCacheConfigurer::disable);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequestCacheInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.formLogin(withDefaults())
				.requestCache(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomRequestCacheInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.formLogin(withDefaults())
				.requestCache((requestCache) -> requestCache
						.requestCache(new NullRequestCache())
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultSecurityConfig {

    @Bean
    InMemoryUserDetailsManager userDetailsManager() {
      // @formatter:off
			return new InMemoryUserDetailsManager(User.withDefaultPasswordEncoder()
					.username("user")
					.password("password")
					.roles("USER")
					.build()
			);
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class PathPatternFactoryBeanConfig {

  }

}

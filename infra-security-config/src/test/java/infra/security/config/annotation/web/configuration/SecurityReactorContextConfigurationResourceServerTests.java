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

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import infra.security.oauth2.server.resource.authentication.TestBearerTokenAuthentications;
import infra.security.oauth2.server.resource.web.reactive.function.client.ServletBearerExchangeFilterFunction;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.util.StringUtils;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.reactive.client.WebClient;
import jakarta.annotation.PreDestroy;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;

/**
 * Tests for applications of {@link SecurityReactorContextConfiguration} in resource
 * servers.
 *
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class SecurityReactorContextConfigurationResourceServerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  // gh-7418
  @Test
  public void requestWhenUsingFilterThenBearerTokenPropagated() throws Exception {
    BearerTokenAuthentication authentication = TestBearerTokenAuthentications.bearer();
    this.spring.register(BearerFilterConfig.class, WebServerConfig.class, Controller.class).autowire();
    MockHttpRequestBuilder authenticatedRequest = get("/token").with(authentication(authentication));
    // @formatter:off
		this.mockMvc.perform(authenticatedRequest)
				.andExpect(status().isOk())
				.andExpect(content().string("Bearer token"));
		// @formatter:on
  }

  // gh-7418
  @Test
  public void requestWhenNotUsingFilterThenBearerTokenNotPropagated() throws Exception {
    BearerTokenAuthentication authentication = TestBearerTokenAuthentications.bearer();
    this.spring.register(BearerFilterlessConfig.class, WebServerConfig.class, Controller.class).autowire();
    MockHttpRequestBuilder authenticatedRequest = get("/token").with(authentication(authentication));
    // @formatter:off
		this.mockMvc.perform(authenticatedRequest)
				.andExpect(status().isOk())
				.andExpect(content().string(""));
		// @formatter:on
  }

  @Test
  public void requestWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    BearerTokenAuthentication authentication = TestBearerTokenAuthentications.bearer();
    this.spring
            .register(BearerFilterConfig.class, WebServerConfig.class, Controller.class,
                    SecurityContextChangedListenerConfig.class)
            .autowire();
    MockHttpRequestBuilder authenticatedRequest = get("/token").with(authentication(authentication));
    // @formatter:off
		this.mockMvc.perform(authenticatedRequest)
				.andExpect(status().isOk())
				.andExpect(content().string("Bearer token"));
		// @formatter:on
    SecurityContextHolderStrategy strategy = this.spring.getContext().getBean(SecurityContextHolderStrategy.class);
    verify(strategy, atLeastOnce()).getContext();
  }

  @Configuration
  @EnableWebSecurity
  static class BearerFilterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.securityContext((context) -> {

      });
      return http.build();
    }

    @Bean
    WebClient rest() {
      ServletBearerExchangeFilterFunction bearer = new ServletBearerExchangeFilterFunction();
      return WebClient.builder().filter(bearer).build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class BearerFilterlessConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

    @Bean
    WebClient rest() {
      return WebClient.create();
    }

  }

  @RestController
  static class Controller {

    private final WebClient rest;

    private final String uri;

    @Autowired
    Controller(MockWebServer server, WebClient rest) {
      this.uri = server.url("/").toString();
      this.rest = rest;
    }

    @GetMapping("/token")
    String token() {
      // @formatter:off
			return this.rest.get()
					.uri(this.uri)
					.retrieve()
					.bodyToMono(String.class)
					.flatMap((result) -> this.rest.get()
							.uri(this.uri)
							.retrieve()
							.bodyToMono(String.class)
					)
					.block();
			// @formatter:on
    }

  }

  @Configuration
  static class WebServerConfig {

    private final MockWebServer server = new MockWebServer();

    @Bean
    MockWebServer server() throws Exception {
      this.server.setDispatcher(new AuthorizationHeaderDispatcher());
      this.server.start();
      return this.server;
    }

    @PreDestroy
    void shutdown() throws Exception {
      this.server.shutdown();
    }

  }

  static class AuthorizationHeaderDispatcher extends Dispatcher {

    @Override
    public MockResponse dispatch(RecordedRequest request) {
      MockResponse response = new MockResponse().setResponseCode(200);
      String header = request.getHeader("Authorization");
      if (!StringUtils.hasText(header)) {
        return response;
      }
      return response.setBody(header);
    }

  }

}

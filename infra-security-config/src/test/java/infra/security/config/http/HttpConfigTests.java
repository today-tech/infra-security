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

import org.apache.http.HttpStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;

import java.util.Iterator;

import infra.beans.factory.FactoryBean;
import infra.beans.factory.annotation.Autowired;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.FilterChainProxy;
import infra.test.web.mock.MockMvc;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationHandler;
import io.micrometer.observation.ObservationRegistry;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class HttpConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/HttpConfigTests";

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void getWhenUsingMinimalConfigurationThenRedirectsToLogin() throws Exception {
    this.spring.configLocations(this.xml("Minimal")).autowire();
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void getWhenUsingMinimalAuthorizationManagerThenRedirectsToLogin() throws Exception {
    this.spring.configLocations(this.xml("MinimalAuthorizationManager")).autowire();
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void getWhenUsingAuthorizationManagerThenRedirectsToLogin() throws Exception {
    this.spring.configLocations(this.xml("AuthorizationManager")).autowire();
    AuthorizationManager<ServerHttpExchange> authorizationManager = this.spring.getContext()
            .getBean(AuthorizationManager.class);
    given(authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(false));
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
    verify(authorizationManager).authorize(any(), any());
  }

  @Test
  public void getWhenUsingMinimalConfigurationThenPreventsSessionAsUrlParameter() throws Exception {
    this.spring.configLocations(this.xml("Minimal")).autowire();
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChainProxy proxy = this.spring.getContext().getBean(FilterChainProxy.class);
    proxy.doFilter(new MockServerHttpExchange(request), (req) -> {

    });
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login");
  }

  @Test
  public void getWhenUsingObservationRegistryThenObservesRequest() throws Exception {
    this.spring.configLocations(this.xml("WithObservationRegistry")).autowire();
    // @formatter:off
		this.mvc.perform(get("/").with(httpBasic("user", "password")))
				.andExpect(status().isNotFound());
		// @formatter:on
    ObservationHandler<Observation.Context> handler = this.spring.getContext().getBean(ObservationHandler.class);
    ArgumentCaptor<Observation.Context> captor = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, times(5)).onStart(captor.capture());
    Iterator<Observation.Context> contexts = captor.getAllValues().iterator();
    assertThat(contexts.next().getContextualName()).isEqualTo("security filterchain before");
    assertThat(contexts.next().getName()).isEqualTo("infra.security.authentications");
    assertThat(contexts.next().getName()).isEqualTo("infra.security.authorizations");
    assertThat(contexts.next().getName()).isEqualTo("infra.security.http.secured.requests");
    assertThat(contexts.next().getContextualName()).isEqualTo("security filterchain after");
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  public static final class MockObservationRegistry implements FactoryBean<ObservationRegistry> {

    private ObservationHandler<Observation.Context> handler = mock(ObservationHandler.class);

    @Override
    public ObservationRegistry getObject() {
      ObservationRegistry registry = ObservationRegistry.create();
      registry.observationConfig().observationHandler(this.handler);
      given(this.handler.supportsContext(any())).willReturn(true);
      return registry;
    }

    @Override
    public Class<?> getObjectType() {
      return ObservationRegistry.class;
    }

    public void setHandler(ObservationHandler<Observation.Context> handler) {
      this.handler = handler;
    }

  }

}

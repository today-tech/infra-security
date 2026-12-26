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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnJre;
import org.junit.jupiter.api.condition.JRE;
import org.junit.jupiter.api.extension.ExtendWith;

import java.net.URI;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.task.SimpleAsyncTaskExecutor;
import infra.core.task.VirtualThreadTaskExecutor;
import infra.http.HttpMethod;
import infra.http.HttpStatus;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.SecurityReactorContextConfiguration.SecurityReactorContextSubscriber;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.server.resource.web.MockExchangeFunction;
import infra.security.web.SecurityFilterChain;
import infra.web.ServerHttpExchange;
import infra.web.HttpContextHolder;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.reactive.client.ClientRequest;
import infra.web.reactive.client.ClientResponse;
import infra.web.reactive.client.ExchangeFilterFunction;
import reactor.core.CoreSubscriber;
import reactor.core.publisher.BaseSubscriber;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Operators;
import reactor.test.StepVerifier;
import reactor.util.context.Context;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link SecurityReactorContextConfiguration}.
 *
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class SecurityReactorContextConfigurationTests {

  private MockRequest servletRequest;

  private MockResponse servletResponse;

  private Authentication authentication;

  private SecurityReactorContextConfiguration.SecurityReactorContextSubscriberRegistrar subscriberRegistrar = new SecurityReactorContextConfiguration.SecurityReactorContextSubscriberRegistrar();

  public final InfraTestContext spring = new InfraTestContext(this);

  @BeforeEach
  public void setup() {
    this.servletRequest = new MockRequest();
    this.servletResponse = new MockResponse();
    this.authentication = new TestingAuthenticationToken("principal", "password");
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
    HttpContextHolder.cleanup();
  }

  @Test
  public void createSubscriberIfNecessaryWhenSubscriberContextContainsSecurityContextAttributesThenReturnOriginalSubscriber() {
    Context context = Context.of(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES, new HashMap<>());
    BaseSubscriber<Object> originalSubscriber = new BaseSubscriber<Object>() {
      @Override
      public Context currentContext() {
        return context;
      }
    };
    CoreSubscriber<Object> resultSubscriber = this.subscriberRegistrar
            .createSubscriberIfNecessary(originalSubscriber);
    assertThat(resultSubscriber).isSameAs(originalSubscriber);
  }

  @Test
  public void createSubscriberIfNecessaryWhenWebSecurityContextAvailableThenCreateWithParentContext() {
    HttpContextHolder.set(new MockServerHttpExchange(this.servletRequest, this.servletResponse));
    SecurityContextHolder.getContext().setAuthentication(this.authentication);
    String testKey = "test_key";
    String testValue = "test_value";
    BaseSubscriber<Object> parent = new BaseSubscriber<Object>() {
      @Override
      public Context currentContext() {
        return Context.of(testKey, testValue);
      }
    };
    CoreSubscriber<Object> subscriber = this.subscriberRegistrar.createSubscriberIfNecessary(parent);
    Context resultContext = subscriber.currentContext();
    assertThat(resultContext.getOrEmpty(testKey)).hasValue(testValue);
    Map<Object, Object> securityContextAttributes = resultContext
            .getOrDefault(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES, null);
    assertThat(securityContextAttributes).hasSize(3);
    assertThat(securityContextAttributes).contains(entry(ServerHttpExchange.class, this.servletRequest),
            entry(MockResponse.class, this.servletResponse),
            entry(Authentication.class, this.authentication));
  }

  @Test
  public void createSubscriberIfNecessaryWhenParentContextContainsSecurityContextAttributesThenUseParentContext() {
    HttpContextHolder.set(new MockServerHttpExchange(this.servletRequest, this.servletResponse));
    SecurityContextHolder.getContext().setAuthentication(this.authentication);
    Context parentContext = Context.of(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES,
            new HashMap<>());
    BaseSubscriber<Object> parent = new BaseSubscriber<Object>() {
      @Override
      public Context currentContext() {
        return parentContext;
      }
    };
    CoreSubscriber<Object> subscriber = this.subscriberRegistrar.createSubscriberIfNecessary(parent);
    Context resultContext = subscriber.currentContext();
    assertThat(resultContext).isSameAs(parentContext);
  }

  @Test
  public void createSubscriberIfNecessaryWhenNotServletRequestAttributesThenStillCreate() {
    HttpContextHolder.set(new MockServerHttpExchange());
    CoreSubscriber<Object> subscriber = this.subscriberRegistrar
            .createSubscriberIfNecessary(Operators.emptySubscriber());
    assertThat(subscriber).isInstanceOf(SecurityReactorContextConfiguration.SecurityReactorContextSubscriber.class);
  }

  @Test
  public void createPublisherWhenLastOperatorAddedThenSecurityContextAttributesAvailable() {
    // Trigger the importing of SecurityReactorContextConfiguration via
    // OAuth2ImportSelector
    this.spring.register(SecurityConfig.class).autowire();
    // Setup for SecurityReactorContextSubscriberRegistrar
    HttpContextHolder
            .set(new MockServerHttpExchange(this.servletRequest, this.servletResponse));
    SecurityContextHolder.getContext().setAuthentication(this.authentication);
    ClientResponse clientResponseOk = ClientResponse.create(HttpStatus.OK).build();
    // @formatter:off
		ExchangeFilterFunction filter = (req, next) -> Mono.deferContextual(Mono::just)
				.filter((ctx) -> ctx.hasKey(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.map((ctx) -> ctx.get(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.cast(Map.class)
				.map((attributes) -> {
					if (attributes.containsKey(ServerHttpExchange.class)
							&& attributes.containsKey(MockResponse.class)
							&& attributes.containsKey(Authentication.class)) {
						return clientResponseOk;
					}
					else {
						return ClientResponse.create(HttpStatus.NOT_FOUND).build();
					}
				});
		// @formatter:on
    ClientRequest clientRequest = ClientRequest.create(HttpMethod.GET, URI.create("https://example.com")).build();
    MockExchangeFunction exchange = new MockExchangeFunction();
    Map<Object, Object> expectedContextAttributes = new HashMap<>();
    expectedContextAttributes.put(ServerHttpExchange.class, this.servletRequest);
    expectedContextAttributes.put(MockResponse.class, this.servletResponse);
    expectedContextAttributes.put(Authentication.class, this.authentication);
    Mono<ClientResponse> clientResponseMono = filter.filter(clientRequest, exchange)
            .flatMap((response) -> filter.filter(clientRequest, exchange));
    // @formatter:off
		StepVerifier.create(clientResponseMono)
				.expectAccessibleContext()
				.contains(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES, expectedContextAttributes)
				.then()
				.expectNext(clientResponseOk)
				.verifyComplete();
		// @formatter:on
  }

  @Test
  public void createPublisherWhenCustomSecurityContextHolderStrategyThenUses() {
    this.spring.register(SecurityConfig.class, SecurityContextChangedListenerConfig.class).autowire();
    SecurityContextHolderStrategy strategy = this.spring.getContext().getBean(SecurityContextHolderStrategy.class);
    strategy.getContext().setAuthentication(this.authentication);
    ClientResponse clientResponseOk = ClientResponse.create(HttpStatus.OK).build();
    // @formatter:off
		ExchangeFilterFunction filter = (req, next) -> Mono.deferContextual(Mono::just)
				.filter((ctx) -> ctx.hasKey(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.map((ctx) -> ctx.get(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.cast(Map.class)
				.map((attributes) -> clientResponseOk);
		// @formatter:on
    ClientRequest clientRequest = ClientRequest.create(HttpMethod.GET, URI.create("https://example.com")).build();
    MockExchangeFunction exchange = new MockExchangeFunction();
    Map<Object, Object> expectedContextAttributes = new HashMap<>();
    expectedContextAttributes.put(ServerHttpExchange.class, null);
    expectedContextAttributes.put(MockResponse.class, null);
    expectedContextAttributes.put(Authentication.class, this.authentication);
    Mono<ClientResponse> clientResponseMono = filter.filter(clientRequest, exchange)
            .flatMap((response) -> filter.filter(clientRequest, exchange));
    // @formatter:off
		StepVerifier.create(clientResponseMono)
				.expectAccessibleContext()
				.contains(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES, expectedContextAttributes)
				.then()
				.expectNext(clientResponseOk)
				.verifyComplete();
		// @formatter:on
    verify(strategy, times(2)).getContext();
  }

  @Test
  public void createPublisherWhenThreadFactoryIsPlatformThenSecurityContextAttributesAvailable() throws Exception {
    this.spring.register(SecurityConfig.class).autowire();

    ThreadFactory threadFactory = Executors.defaultThreadFactory();
    assertContextAttributesAvailable(threadFactory);
  }

  @Test
  @DisabledOnJre(JRE.JAVA_17)
  public void createPublisherWhenThreadFactoryIsVirtualThenSecurityContextAttributesAvailable() throws Exception {
    this.spring.register(SecurityConfig.class).autowire();

    ThreadFactory threadFactory = new VirtualThreadTaskExecutor().getVirtualThreadFactory();
    assertContextAttributesAvailable(threadFactory);
  }

  private void assertContextAttributesAvailable(ThreadFactory threadFactory) throws Exception {
    Map<Object, Object> expectedContextAttributes = new HashMap<>();
    expectedContextAttributes.put(ServerHttpExchange.class, this.servletRequest);
    expectedContextAttributes.put(MockResponse.class, this.servletResponse);
    expectedContextAttributes.put(Authentication.class, this.authentication);

    try (SimpleAsyncTaskExecutor taskExecutor = new SimpleAsyncTaskExecutor(threadFactory)) {
      Future<Map<Object, Object>> future = taskExecutor.submit(this::propagateRequestAttributes);
      assertThat(future.get()).isEqualTo(expectedContextAttributes);
    }
  }

  private Map<Object, Object> propagateRequestAttributes() {
    var requestAttributes = new MockServerHttpExchange(this.servletRequest, this.servletResponse);
    HttpContextHolder.set(requestAttributes);

    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(this.authentication);
    SecurityContextHolder.setContext(securityContext);

    // @formatter:off
		return Mono.deferContextual(Mono::just)
				.filter((ctx) -> ctx.hasKey(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.map((ctx) -> ctx.<Map<Object, Object>>get(SecurityReactorContextSubscriber.SECURITY_CONTEXT_ATTRIBUTES))
				.map((attributes) -> {
					Map<Object, Object> map = new HashMap<>();
					// Copy over items from lazily loaded map
					Arrays.asList(ServerHttpExchange.class, MockResponse.class, Authentication.class)
							.forEach((key) -> map.put(key, attributes.get(key)));
					return map;
				})
				.block();
		// @formatter:on
  }

  @Configuration
  @EnableWebSecurity
  static class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

}

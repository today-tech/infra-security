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

package infra.security.config.annotation.rsocket;

import java.util.ArrayList;
import java.util.List;

import io.rsocket.core.RSocketServer;
import io.rsocket.exceptions.RejectedSetupException;
import io.rsocket.frame.decoder.PayloadDecoder;
import io.rsocket.transport.netty.server.CloseableChannel;
import io.rsocket.transport.netty.server.TcpServerTransport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.messaging.handler.annotation.MessageMapping;
import infra.messaging.rsocket.RSocketRequester;
import infra.messaging.rsocket.annotation.support.RSocketMessageHandler;
import infra.security.authentication.AuthenticationTrustResolver;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.rsocket.core.PayloadSocketAcceptorInterceptor;
import infra.security.rsocket.core.SecuritySocketAcceptorInterceptor;
import infra.security.rsocket.util.matcher.PayloadExchangeAuthorizationContext;
import infra.stereotype.Controller;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Andrey Litvitski
 */
@ContextConfiguration
@ExtendWith(InfraExtension.class)
public class AnonymousAuthenticationITests {

	@Autowired
	RSocketMessageHandler handler;

	@Autowired
	SecuritySocketAcceptorInterceptor interceptor;

	@Autowired
	ServerController controller;

	private CloseableChannel server;

	private RSocketRequester requester;

	@BeforeEach
	public void setup() {
		// @formatter:off
		this.server = RSocketServer.create()
				.payloadDecoder(PayloadDecoder.ZERO_COPY)
				.interceptors((registry) -> registry.forSocketAcceptor(this.interceptor)
				)
				.acceptor(this.handler.responder())
				.bind(TcpServerTransport.create("localhost", 0))
				.block();
		// @formatter:on
	}

	@AfterEach
	public void dispose() {
		this.requester.rsocket().dispose();
		this.server.dispose();
		this.controller.payloads.clear();
	}

	@Test
	public void requestWhenAnonymousDisabledThenRespondsWithForbidden() {
		this.requester = RSocketRequester.builder()
			.rsocketStrategies(this.handler.getRSocketStrategies())
			.connectTcp("localhost", this.server.address().getPort())
			.block();
		String data = "andrew";
		assertThatExceptionOfType(RejectedSetupException.class).isThrownBy(
				() -> this.requester.route("secure.retrieve-mono").data(data).retrieveMono(String.class).block());
		assertThat(this.controller.payloads).isEmpty();
	}

	@Configuration
	@EnableRSocketSecurity
	static class Config {

		@Bean
		ServerController controller() {
			return new ServerController();
		}

		@Bean
		RSocketMessageHandler messageHandler() {
			return new RSocketMessageHandler();
		}

		@Bean
		PayloadSocketAcceptorInterceptor rsocketInterceptor(RSocketSecurity rsocket) {
			AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
			ReactiveAuthorizationManager<PayloadExchangeAuthorizationContext> anonymous = (authentication,
					exchange) -> authentication.map(trustResolver::isAnonymous).map(AuthorizationDecision::new);
			rsocket.authorizePayload((authorize) -> authorize.anyExchange().access(anonymous));
			rsocket.anonymous((anonymousAuthentication) -> anonymousAuthentication.disable());
			return rsocket.build();
		}

	}

	@Controller
	static class ServerController {

		private List<String> payloads = new ArrayList<>();

		@MessageMapping("**")
		String retrieveMono(String payload) {
			add(payload);
			return "Hi " + payload;
		}

		private void add(String p) {
			this.payloads.add(p);
		}

	}

}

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
import java.util.Arrays;
import java.util.List;

import io.rsocket.core.RSocketServer;
import io.rsocket.frame.decoder.PayloadDecoder;
import io.rsocket.metadata.WellKnownMimeType;
import io.rsocket.transport.netty.server.CloseableChannel;
import io.rsocket.transport.netty.server.TcpServerTransport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import reactor.core.publisher.Mono;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.messaging.handler.annotation.MessageMapping;
import infra.messaging.rsocket.RSocketRequester;
import infra.messaging.rsocket.RSocketStrategies;
import infra.messaging.rsocket.annotation.support.RSocketMessageHandler;
import infra.security.config.Customizer;
import infra.security.oauth2.core.oidc.IdTokenClaimNames;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.ReactiveJwtDecoder;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.rsocket.core.PayloadSocketAcceptorInterceptor;
import infra.security.rsocket.core.SecuritySocketAcceptorInterceptor;
import infra.security.rsocket.metadata.BearerTokenAuthenticationEncoder;
import infra.security.rsocket.metadata.BearerTokenMetadata;
import infra.stereotype.Controller;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.util.MimeType;
import infra.util.MimeTypeUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * @author Rob Winch
 */
@ContextConfiguration
@ExtendWith(InfraExtension.class)
public class JwtITests {

	@Autowired
	RSocketMessageHandler handler;

	@Autowired
	SecuritySocketAcceptorInterceptor interceptor;

	@Autowired
	ServerController controller;

	@Autowired
	ReactiveJwtDecoder decoder;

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
	public void routeWhenBearerThenAuthorized() {
		BearerTokenMetadata credentials = new BearerTokenMetadata("token");
		given(this.decoder.decode(any())).willReturn(Mono.just(jwt()));
		// @formatter:off
		this.requester = requester()
			.setupMetadata(credentials.getToken(), BearerTokenMetadata.BEARER_AUTHENTICATION_MIME_TYPE)
			.connectTcp(this.server.address().getHostName(), this.server.address().getPort())
			.block();
		String hiRob = this.requester.route("secure.retrieve-mono")
			.data("rob")
			.retrieveMono(String.class)
			.block();
		// @formatter:on
		assertThat(hiRob).isEqualTo("Hi rob");
	}

	@Test
	public void routeWhenAuthenticationBearerThenAuthorized() {
		MimeType authenticationMimeType = MimeTypeUtils
			.parseMimeType(WellKnownMimeType.MESSAGE_RSOCKET_AUTHENTICATION.getString());
		BearerTokenMetadata credentials = new BearerTokenMetadata("token");
		given(this.decoder.decode(any())).willReturn(Mono.just(jwt()));
		// @formatter:off
		this.requester = requester().setupMetadata(credentials, authenticationMimeType)
				.connectTcp(this.server.address().getHostName(), this.server.address().getPort())
				.block();
		String hiRob = this.requester.route("secure.retrieve-mono")
				.data("rob")
				.retrieveMono(String.class).block();
		// @formatter:on
		assertThat(hiRob).isEqualTo("Hi rob");
	}

	private Jwt jwt() {
		return TestJwts.jwt()
			.claim(IdTokenClaimNames.ISS, "https://issuer.example.com")
			.claim(IdTokenClaimNames.SUB, "rob")
			.claim(IdTokenClaimNames.AUD, Arrays.asList("client-id"))
			.build();
	}

	private RSocketRequester.Builder requester() {
		return RSocketRequester.builder().rsocketStrategies(this.handler.getRSocketStrategies());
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
			RSocketMessageHandler handler = new RSocketMessageHandler();
			handler.setRSocketStrategies(rsocketStrategies());
			return handler;
		}

		@Bean
		RSocketStrategies rsocketStrategies() {
			return RSocketStrategies.builder().encoder(new BearerTokenAuthenticationEncoder()).build();
		}

		@Bean
		PayloadSocketAcceptorInterceptor rsocketInterceptor(RSocketSecurity rsocket) {
			rsocket.authorizePayload((authorize) -> authorize.anyRequest().authenticated().anyExchange().permitAll())
				.jwt(Customizer.withDefaults());
			return rsocket.build();
		}

		@Bean
		ReactiveJwtDecoder jwtDecoder() {
			return mock(ReactiveJwtDecoder.class);
		}

	}

	@Controller
	static class ServerController {

		private List<String> payloads = new ArrayList<>();

		@MessageMapping("**")
		String connect(String payload) {
			return "Hi " + payload;
		}

	}

}

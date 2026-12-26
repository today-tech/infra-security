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

package infra.security.docs.features.integrations.rest.configurationwebclient;

import okhttp3.mockwebserver.MockWebServer;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.docs.features.integrations.rest.clientregistrationid.UserService;
import infra.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.client.support.OAuth2RestClientHttpServiceGroupConfigurer;
import infra.security.oauth2.client.web.reactive.function.client.support.OAuth2WebClientHttpServiceGroupConfigurer;
import infra.web.reactive.function.client.support.WebClientHttpServiceGroupConfigurer;
import infra.web.service.registry.HttpServiceGroup;
import infra.web.service.registry.ImportHttpServices;

import static org.mockito.Mockito.mock;

/**
 * Documentation for {@link OAuth2RestClientHttpServiceGroupConfigurer}.
 * @author Rob Winch
 */
@Configuration(proxyBeanMethods = false)
@ImportHttpServices(types = UserService.class, clientType = HttpServiceGroup.ClientType.WEB_CLIENT)
public class ServerWebClientHttpInterfaceIntegrationConfiguration {

	// tag::config[]
	@Bean
	OAuth2WebClientHttpServiceGroupConfigurer securityConfigurer(
			ReactiveOAuth2AuthorizedClientManager manager) {
		return OAuth2WebClientHttpServiceGroupConfigurer.from(manager);
	}
	// end::config[]

	@Bean
	ReactiveOAuth2AuthorizedClientManager authorizedClientManager() {
		return mock(ReactiveOAuth2AuthorizedClientManager.class);
	}

	@Bean
	WebClientHttpServiceGroupConfigurer groupConfigurer(MockWebServer server) {
		return groups -> {
			String baseUrl = server.url("").toString();
			groups
				.forEachClient((group, builder) -> builder
				.baseUrl(baseUrl)
				.defaultHeader("Accept", "application/vnd.github.v3+json"));
		};
	}

	@Bean
	MockWebServer mockServer() {
		return new MockWebServer();
	}
}

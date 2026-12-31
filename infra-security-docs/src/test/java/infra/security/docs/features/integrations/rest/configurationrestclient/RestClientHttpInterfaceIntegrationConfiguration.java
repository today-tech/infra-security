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

package infra.security.docs.features.integrations.rest.configurationrestclient;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.service.registry.ImportHttpServices;
import infra.http.service.support.RestClientHttpServiceGroupConfigurer;
import infra.security.docs.features.integrations.rest.clientregistrationid.UserService;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.client.support.OAuth2RestClientHttpServiceGroupConfigurer;
import okhttp3.mockwebserver.MockWebServer;

import static org.mockito.Mockito.mock;

/**
 * Documentation for {@link OAuth2RestClientHttpServiceGroupConfigurer}.
 *
 * @author Rob Winch
 */
@Configuration(proxyBeanMethods = false)
@ImportHttpServices(types = UserService.class)
public class RestClientHttpInterfaceIntegrationConfiguration {

  // tag::config[]
  @Bean
  OAuth2RestClientHttpServiceGroupConfigurer securityConfigurer(
          OAuth2AuthorizedClientManager manager) {
    return OAuth2RestClientHttpServiceGroupConfigurer.from(manager);
  }
  // end::config[]

  @Bean
  OAuth2AuthorizedClientManager authorizedClientManager() {
    return mock(OAuth2AuthorizedClientManager.class);
  }

  @Bean
  RestClientHttpServiceGroupConfigurer groupConfigurer(MockWebServer server) {
    return groups -> {
      groups.forEachClient((group, builder) -> builder
              .baseURI(server.url("").toString())
              .defaultHeader("Accept", "application/vnd.github.v3+json"));
    };
  }

  @Bean
  MockWebServer mockServer() {
    return new MockWebServer();
  }
}

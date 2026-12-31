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

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.service.registry.HttpServiceGroup;
import infra.http.service.registry.ImportHttpServices;
import infra.http.service.support.WebClientHttpServiceGroupConfigurer;
import infra.security.docs.features.integrations.rest.clientregistrationid.UserService;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.ClientAttributes;
import infra.security.oauth2.client.web.client.ClientRegistrationIdProcessor;
import infra.webclient.ClientRequest;
import okhttp3.mockwebserver.MockWebServer;

import static org.mockito.Mockito.mock;

/**
 * Adds OAuth2 authorization to HTTP service methods backed by WebClient.
 *
 * @author Rob Winch
 */
@Configuration(proxyBeanMethods = false)
@ImportHttpServices(types = UserService.class, clientType = HttpServiceGroup.ClientType.WEB_CLIENT)
public class ServerWebClientHttpInterfaceIntegrationConfiguration {

  // tag::config[]
  @Bean
  WebClientHttpServiceGroupConfigurer securityConfigurer(ReactiveOAuth2AuthorizedClientManager manager) {
    return groups -> {
      groups.forEachProxyFactory((group, factory) ->
              factory.httpRequestValuesProcessor(ClientRegistrationIdProcessor.DEFAULT_INSTANCE));
      groups.forEachClient((group, builder) -> builder.filter((request, next) -> {
        String registrationId = ClientAttributes.resolveClientRegistrationId(request.attributes());
        if (registrationId == null) {
          return next.exchange(request);
        }
        OAuth2AuthorizeRequest authorization = OAuth2AuthorizeRequest.withClientRegistrationId(registrationId)
                .principal("user-service").build();
        return manager.authorize(authorization)
                .map(client -> ClientRequest.from(request)
                        .headers(headers -> headers.setBearerAuth(client.getAccessToken().getTokenValue())).build())
                .defaultIfEmpty(request)
                .flatMap(next::exchange);
      }));
    };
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
                      .baseURI(baseUrl)
                      .defaultHeader("Accept", "application/vnd.github.v3+json"));
    };
  }

  @Bean
  MockWebServer mockServer() {
    return new MockWebServer();
  }
}

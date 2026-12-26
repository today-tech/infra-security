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

package infra.security.docs.servlet.oauth2.resourceserver.opaquetokentimeoutsrestclient;

import java.time.Duration;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.client.SimpleClientHttpRequestFactory;
import infra.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import infra.security.oauth2.server.resource.introspection.RestClientOpaqueTokenIntrospector;
import infra.web.client.RestClient;

@Configuration
public class RestClientOpaqueTokenIntrospectorConfiguration {

	// tag::restclient-simple[]
	@Bean
	public OpaqueTokenIntrospector introspector(String introspectionUri, String clientId, String clientSecret) {
		return RestClientOpaqueTokenIntrospector.withIntrospectionUri(introspectionUri)
				.clientId(clientId)
				.clientSecret(clientSecret)
				.build();
	}
	// end::restclient-simple[]

	// tag::restclient-timeouts[]
	@Bean
	public OpaqueTokenIntrospector introspectorWithTimeouts(String introspectionUri, String clientId,
			String clientSecret) {
		SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
		requestFactory.setConnectTimeout(Duration.ofSeconds(60));
		requestFactory.setReadTimeout(Duration.ofSeconds(60));
		RestClient restClient = RestClient.builder()
				.requestFactory(requestFactory)
				.defaultHeaders((headers) -> headers.setBasicAuth(clientId, clientSecret))
				.build();
		return new RestClientOpaqueTokenIntrospector(introspectionUri, restClient);
	}
	// end::restclient-timeouts[]

}

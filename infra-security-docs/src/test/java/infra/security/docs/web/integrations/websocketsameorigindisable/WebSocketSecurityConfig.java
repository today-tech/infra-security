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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.integrations.websocketsameorigindisable;

import infra.context.ApplicationContext;
import infra.context.annotation.Configuration;
import infra.messaging.Message;
import infra.messaging.handler.invocation.HandlerMethodArgumentResolver;
import infra.messaging.simp.config.AbstractMessageBrokerConfiguration;
import infra.messaging.simp.config.ChannelRegistration;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.InfraAuthorizationEventPublisher;
import infra.security.messaging.access.intercept.AuthorizationChannelInterceptor;
import infra.security.messaging.context.AuthenticationPrincipalArgumentResolver;
import infra.security.messaging.context.SecurityContextChannelInterceptor;

import java.util.List;

// tag::snippet[]
@Configuration
public abstract class WebSocketSecurityConfig extends AbstractMessageBrokerConfiguration {

	private final ApplicationContext applicationContext;

	private final AuthorizationManager<Message<?>> authorizationManager;

	public WebSocketSecurityConfig(ApplicationContext applicationContext, AuthorizationManager<Message<?>> authorizationManager) {
		this.applicationContext = applicationContext;
		this.authorizationManager = authorizationManager;
	}

	@Override
	public void addArgumentResolvers(List<HandlerMethodArgumentResolver> argumentResolvers) {
		argumentResolvers.add(new AuthenticationPrincipalArgumentResolver());
	}

	@Override
	public void configureClientInboundChannel(ChannelRegistration registration) {
		AuthorizationChannelInterceptor authz = new AuthorizationChannelInterceptor(authorizationManager);
		AuthorizationEventPublisher publisher = new InfraAuthorizationEventPublisher(applicationContext);
		authz.setAuthorizationEventPublisher(publisher);
		registration.interceptors(new SecurityContextChannelInterceptor(), authz);
	}

}
// end::snippet[]

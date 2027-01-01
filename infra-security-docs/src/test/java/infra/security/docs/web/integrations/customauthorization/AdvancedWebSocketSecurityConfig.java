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

package infra.security.docs.web.integrations.customauthorization;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.messaging.Message;
import infra.security.authorization.AuthorizationManager;
import infra.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager;

import static infra.messaging.simp.SimpMessageType.MESSAGE;
import static infra.messaging.simp.SimpMessageType.SUBSCRIBE;

// tag::snippet[]
@Configuration
public class AdvancedWebSocketSecurityConfig {

	@Bean
	public AuthorizationManager<Message<?>> messageAuthorizationManager(MessageMatcherDelegatingAuthorizationManager.Builder messages) {
		messages
			.nullDestMatcher().authenticated() // <1>
			.simpSubscribeDestMatchers("/user/queue/errors").permitAll() // <2>
			.simpDestMatchers("/app/**").hasRole("USER") // <3>
			.simpSubscribeDestMatchers("/user/**", "/topic/friends/*").hasRole("USER") // <4>
			.simpTypeMatchers(MESSAGE, SUBSCRIBE).denyAll() // <5>
			.anyMessage().denyAll(); // <6>

		return messages.build();
	}

}
// end::snippet[]
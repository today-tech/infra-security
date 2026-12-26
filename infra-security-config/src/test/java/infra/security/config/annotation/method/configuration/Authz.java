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

package infra.security.config.annotation.method.configuration;

import org.aopalliance.intercept.MethodInvocation;
import reactor.core.publisher.Mono;

import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.core.Authentication;
import infra.stereotype.Component;

/**
 * @author Rob Winch
 * @author Evgeniy Cheban
 */
@Component
public class Authz {

	public boolean check(boolean result) {
		return result;
	}

	public boolean check(long id) {
		return id % 2 == 0;
	}

	public Mono<Boolean> checkReactive(long id) {
		return Mono.defer(() -> Mono.just(id % 2 == 0));
	}

	public boolean check(Authentication authentication, String message) {
		return message != null && message.contains(authentication.getName());
	}

	public AuthorizationResult checkResult(boolean result) {
		return new AuthzResult(result);
	}

	public Mono<AuthorizationResult> checkReactiveResult(boolean result) {
		return Mono.just(checkResult(result));
	}

	public AuthorizationManager<MethodInvocation> checkManager(long id) {
		return (authentication, context) -> new AuthorizationDecision(check(id));
	}

	public ReactiveAuthorizationManager<MethodInvocation> checkReactiveManager(long id) {
		return (authentication, context) -> checkReactive(id).map(AuthorizationDecision::new);
	}

	@SuppressWarnings("serial")
	public static class AuthzResult extends AuthorizationDecision {

		public AuthzResult(boolean granted) {
			super(granted);
		}

	}

}

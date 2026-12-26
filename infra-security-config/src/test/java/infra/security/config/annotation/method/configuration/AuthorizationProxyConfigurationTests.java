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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.security.access.AccessDeniedException;
import infra.security.access.prepost.PostAuthorize;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authentication.TestAuthentication;
import infra.security.authorization.AuthorizationProxyFactory;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.context.ReactiveSecurityContextHolder;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link PrePostMethodSecurityConfiguration}.
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class AuthorizationProxyConfigurationTests {

	public final InfraTestContext spring = new InfraTestContext(this);

	@Autowired
	AuthorizationProxyFactory proxyFactory;

	@WithMockUser
	@Test
	public void proxyWhenNotPreAuthorizedThenDenies() {
		this.spring.register(DefaultsConfig.class).autowire();
		Toaster toaster = this.proxyFactory.proxy(new Toaster());
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(toaster::makeToast)
			.withMessage("Access Denied");
		assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(toaster::extractBread)
			.withMessage("Access Denied");
	}

	@WithMockUser(roles = "ADMIN")
	@Test
	public void proxyWhenPreAuthorizedThenAllows() {
		this.spring.register(DefaultsConfig.class).autowire();
		Toaster toaster = this.proxyFactory.proxy(new Toaster());
		toaster.makeToast();
		assertThat(toaster.extractBread()).isEqualTo("yummy");
	}

	@Test
	public void proxyReactiveWhenNotPreAuthorizedThenDenies() {
		this.spring.register(ReactiveDefaultsConfig.class).autowire();
		Toaster toaster = this.proxyFactory.proxy(new Toaster());
		Authentication user = TestAuthentication.authenticatedUser();
		StepVerifier
			.create(toaster.reactiveMakeToast().contextWrite(ReactiveSecurityContextHolder.withAuthentication(user)))
			.verifyError(AccessDeniedException.class);
		StepVerifier
			.create(toaster.reactiveExtractBread().contextWrite(ReactiveSecurityContextHolder.withAuthentication(user)))
			.verifyError(AccessDeniedException.class);
	}

	@Test
	public void proxyReactiveWhenPreAuthorizedThenAllows() {
		this.spring.register(ReactiveDefaultsConfig.class).autowire();
		Toaster toaster = this.proxyFactory.proxy(new Toaster());
		Authentication admin = TestAuthentication.authenticatedAdmin();
		StepVerifier
			.create(toaster.reactiveMakeToast().contextWrite(ReactiveSecurityContextHolder.withAuthentication(admin)))
			.expectNext()
			.verifyComplete();
	}

	@EnableMethodSecurity
	@Configuration
	static class DefaultsConfig {

	}

	@EnableReactiveMethodSecurity
	@Configuration
	static class ReactiveDefaultsConfig {

	}

	static class Toaster {

		@PreAuthorize("hasRole('ADMIN')")
		void makeToast() {

		}

		@PostAuthorize("hasRole('ADMIN')")
		String extractBread() {
			return "yummy";
		}

		@PreAuthorize("hasRole('ADMIN')")
		Mono<Void> reactiveMakeToast() {
			return Mono.empty();
		}

		@PostAuthorize("hasRole('ADMIN')")
		Mono<String> reactiveExtractBread() {
			return Mono.just("yummy");
		}

	}

}

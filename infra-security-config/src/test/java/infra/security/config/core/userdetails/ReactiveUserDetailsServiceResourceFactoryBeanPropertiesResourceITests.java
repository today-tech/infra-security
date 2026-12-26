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

package infra.security.config.core.userdetails;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.core.userdetails.ReactiveUserDetailsService;
import infra.security.util.InMemoryResource;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
public class ReactiveUserDetailsServiceResourceFactoryBeanPropertiesResourceITests {

	@Autowired
	ReactiveUserDetailsService users;

	@Test
	public void loadUserByUsernameWhenUserFoundThenNotNull() {
		assertThat(this.users.findByUsername("user").block()).isNotNull();
	}

	@Configuration
	static class Config {

		@Bean
		ReactiveUserDetailsServiceResourceFactoryBean userDetailsService() {
			return ReactiveUserDetailsServiceResourceFactoryBean
				.fromResource(new InMemoryResource("user=password,ROLE_USER"));
		}

	}

}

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

package infra.security.config.annotation.authentication.configuration;

import infra.core.annotation.Order;

import infra.security.authentication.AuthenticationManager;
import infra.security.config.annotation.SecurityConfigurer;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;

/**
 * A {@link SecurityConfigurer} that can be exposed as a bean to configure the global
 * {@link AuthenticationManagerBuilder}. Beans of this type are automatically used by
 * {@link AuthenticationConfiguration} to configure the global
 * {@link AuthenticationManagerBuilder}.
 *
 * @author Rob Winch
 */
@Order(100)
public abstract class GlobalAuthenticationConfigurerAdapter
        implements SecurityConfigurer<AuthenticationManager, AuthenticationManagerBuilder> {

  @Override
  public void init(AuthenticationManagerBuilder auth) {
  }

  @Override
  public void configure(AuthenticationManagerBuilder auth) {
  }

}

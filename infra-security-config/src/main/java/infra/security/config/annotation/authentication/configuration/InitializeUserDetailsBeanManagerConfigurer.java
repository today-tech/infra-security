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

package infra.security.config.annotation.authentication.configuration;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.context.ApplicationContext;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.logging.LogMessage;

import java.util.Arrays;

import infra.security.authentication.dao.DaoAuthenticationProvider;
import infra.security.authentication.password.CompromisedPasswordChecker;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.core.userdetails.UserDetailsPasswordService;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.crypto.password.PasswordEncoder;

/**
 * Lazily initializes the global authentication with a {@link UserDetailsService} if it is
 * not yet configured and there is only a single Bean of that type. Optionally, if a
 * {@link PasswordEncoder} is defined will wire this up too.
 *
 * @author Rob Winch
 * @author Ngoc Nhan
 */
@Order(InitializeUserDetailsBeanManagerConfigurer.DEFAULT_ORDER)
class InitializeUserDetailsBeanManagerConfigurer extends GlobalAuthenticationConfigurerAdapter {

  static final int DEFAULT_ORDER = Ordered.LOWEST_PRECEDENCE - 5000;

  private final ApplicationContext context;

  /**
   * @param context the application context to search for a user details service
   */
  InitializeUserDetailsBeanManagerConfigurer(ApplicationContext context) {
    this.context = context;
  }

  @Override
  public void init(AuthenticationManagerBuilder auth) {
    auth.apply(new InitializeUserDetailsManagerConfigurer());
  }

  class InitializeUserDetailsManagerConfigurer extends GlobalAuthenticationConfigurerAdapter {

    private final Logger logger = LoggerFactory.getLogger(getClass());

    @Override
    public void configure(AuthenticationManagerBuilder auth) {
      String[] beanNames = InitializeUserDetailsBeanManagerConfigurer.this.context
              .getBeanNamesForType(UserDetailsService.class);
      if (auth.isConfigured()) {
        if (beanNames.length > 0) {
          this.logger.warn("Global AuthenticationManager configured with an AuthenticationProvider bean. "
                  + "UserDetailsService beans will not be used by INFRA Security for automatically configuring username/password login. "
                  + "Consider removing the AuthenticationProvider bean. "
                  + "Alternatively, consider using the UserDetailsService in a manually instantiated DaoAuthenticationProvider. "
                  + "If the current configuration is intentional, to turn off this warning, "
                  + "increase the logging level of 'configuration.authentication.annotation.infra.security.config.InitializeUserDetailsBeanManagerConfigurer' to ERROR");
        }
        return;
      }

      if (beanNames.length == 0) {
        return;
      }
      else if (beanNames.length > 1) {
        this.logger.warn(LogMessage.format("Found %s UserDetailsService beans, with names %s. "
                        + "Global Authentication Manager will not use a UserDetailsService for username/password login. "
                        + "Consider publishing a single UserDetailsService bean.", beanNames.length,
                Arrays.toString(beanNames)));
        return;
      }
      UserDetailsService userDetailsService = InitializeUserDetailsBeanManagerConfigurer.this.context
              .getBean(beanNames[0], UserDetailsService.class);
      PasswordEncoder passwordEncoder = getBeanOrNull(PasswordEncoder.class);
      UserDetailsPasswordService passwordManager = getBeanOrNull(UserDetailsPasswordService.class);
      CompromisedPasswordChecker passwordChecker = getBeanOrNull(CompromisedPasswordChecker.class);
      DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
      if (passwordEncoder != null) {
        provider.setPasswordEncoder(passwordEncoder);
      }
      if (passwordManager != null) {
        provider.setUserDetailsPasswordService(passwordManager);
      }
      if (passwordChecker != null) {
        provider.setCompromisedPasswordChecker(passwordChecker);
      }
      provider.afterPropertiesSet();
      auth.authenticationProvider(provider);
      this.logger.info(LogMessage.format(
              "Global AuthenticationManager configured with UserDetailsService bean with name %s", beanNames[0]));
    }

    /**
     * @return a bean of the requested class if there's just a single registered
     * component, null otherwise.
     */
    private <T> T getBeanOrNull(Class<T> type) {
      return InitializeUserDetailsBeanManagerConfigurer.this.context.getBeanProvider(type).getIfUnique();
    }

  }

}

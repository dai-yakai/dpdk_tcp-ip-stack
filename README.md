# Debug(删)
## Rule
### 统一规定函数返回值
1. 返回值 == 0    --> success
2. 返回值 <  0    --> failure
3. 返回值 >  0    --> 返回业务状态码


# 设置
修改ps_config.h中ENABLE_KNI_APP的值，开启/关闭KNI
from setuptools import setup, find_packages
setup(name='vulnscan', version='1.0.0', author='Yassine Lasraoui',
      url='https://github.com/redX000/VulnScan', packages=find_packages(),
      python_requires='>=3.7',
      entry_points={'console_scripts': ['vulnscan=vulnscan.__main__:main']})
